#!/usr/bin/env bash
# Cut a Meme Watcher release: build --release, pack meme-watcher-<version>-<target>.tar.gz, sign it, and print (or run)
# the GitHub commands that create the release and upload the three assets.
#
#   MEME_WATCHER_KEY=/path/to/release.key scripts/release.sh            # build + pack + sign, print the publish commands
#   MEME_WATCHER_KEY=... scripts/release.sh --publish                   # also create the GitHub release and upload (needs `gh auth`)
#   MEME_WATCHER_KEY=... scripts/release.sh --publish --target T        # label for a binary built for another target
#
# The private key is read from the file named by MEME_WATCHER_KEY (mode 0600, outside any git repository). It is never
# copied into the repository or the output directory. See docs/WATCHER-RELEASES.md.
set -euo pipefail

REPO="eduardocruz/meme-node"
cd "$(dirname "$0")/.."

publish=0
target=""
features=""
while [ $# -gt 0 ]; do
  case "$1" in
    --publish) publish=1 ;;
    --target) target="$2"; shift ;;
    --features) features="$2"; shift ;;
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

if [ -z "$(git status --porcelain --untracked-files=no)" ]; then :; else
  echo "working tree has uncommitted changes: release builds must come from a clean commit" >&2
  exit 1
fi

# Build.
if [ -n "$features" ]; then
  cargo build --release --locked --bin meme-watcher --features "$features"
else
  cargo build --release --locked --bin meme-watcher
fi
bin=target/release/meme-watcher
[ -n "$target" ] || target="$("$bin" status | sed -n 's/.*"target":"\([^"]*\)".*/\1/p')"
[ -n "$target" ] || { echo "cannot determine the target triple" >&2; exit 1; }

# Pack: one file, `meme-watcher`, at the top of the archive.
out="dist/$tag"
rm -rf "$out"; mkdir -p "$out"
art="meme-watcher-$version-$target.tar.gz"
stage="$(mktemp -d)"
cp "$bin" "$stage/meme-watcher"
chmod 755 "$stage/meme-watcher"
tar -C "$stage" -czf "$out/$art" meme-watcher
rm -rf "$stage"

# Sign (hashes the artifact, writes <art>.manifest.json and <art>.sig).
"$bin" release sign --key "$MEME_WATCHER_KEY" --artifact "$out/$art" --version "$version" --target "$target" ${MEME_WATCHER_MIN_VERSION:+--min-version "$MEME_WATCHER_MIN_VERSION"}

echo
echo "Assets in $out:"
ls -l "$out"

cmds=(
  "gh release create $tag --repo $REPO --title \"Meme Watcher $version\" --notes \"Meme Watcher $version ($target). Verify with the embedded keys: meme-watcher update --check.\" $out/$art $out/$art.manifest.json $out/$art.sig"
)
echo
echo "Publish with:"
printf '  %s\n' "${cmds[@]}"
echo "To add another target to an existing release:"
echo "  gh release upload $tag --repo $REPO $out/$art $out/$art.manifest.json $out/$art.sig"
echo
echo "Without gh, with the REST API (GITHUB_TOKEN needs contents:write):"
echo "  id=\$(curl -sS -X POST -H \"Authorization: Bearer \$GITHUB_TOKEN\" -H 'Accept: application/vnd.github+json' https://api.github.com/repos/$REPO/releases -d '{\"tag_name\":\"$tag\",\"name\":\"Meme Watcher $version\"}' | sed -n 's/.*\"id\": *\\([0-9]*\\),.*/\\1/p' | head -1)"
echo "  for f in $art $art.manifest.json $art.sig; do curl -sS -X POST -H \"Authorization: Bearer \$GITHUB_TOKEN\" -H 'Content-Type: application/octet-stream' --data-binary @$out/\$f \"https://uploads.github.com/repos/$REPO/releases/\$id/assets?name=\$f\"; done"

if [ "$publish" = 1 ]; then
  echo
  echo "Publishing $tag ..."
  if gh release view "$tag" --repo "$REPO" >/dev/null 2>&1; then
    gh release upload "$tag" --repo "$REPO" --clobber "$out/$art" "$out/$art.manifest.json" "$out/$art.sig"
  else
    gh release create "$tag" --repo "$REPO" --title "Meme Watcher $version" --notes "Meme Watcher $version ($target). Verify with the embedded keys: meme-watcher update --check." "$out/$art" "$out/$art.manifest.json" "$out/$art.sig"
  fi
  echo "done: https://github.com/$REPO/releases/tag/$tag"
fi
