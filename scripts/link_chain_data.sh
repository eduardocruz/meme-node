#!/usr/bin/env bash
# Link the chain archive that is NOT stored in this repo into testdata/, so the archive replay tests and
# `meme-node conformance` replay vectors run. The data lives in the spec repo (spec/data); see docs/CHAIN-DATA.md.
# Only the original archive chunks (heights 0..39199) are linked: the replay fixtures were recorded on exactly those.
# Usage: MEME_DATA=/path/to/6529-validator-binary/spec/data scripts/link_chain_data.sh
set -euo pipefail
: "${MEME_DATA:?set MEME_DATA to the spec data folder (6529-validator-binary, spec/data)}"
root="$(cd "$(dirname "$0")/.." && pwd)"
dst="$root/testdata/archive/bodies-all"
[ -d "$MEME_DATA/bodies-all" ] && [ -f "$MEME_DATA/randao-mixes-all.txt" ] || { echo "no bodies-all/ or randao-mixes-all.txt in $MEME_DATA" >&2; exit 1; }
rm -rf "$dst"; mkdir -p "$dst"
n=0
for f in "$MEME_DATA"/bodies-all/bodies-*-*.txt.gz; do
  lo=$(basename "$f" | sed -E 's/^bodies-([0-9]+)-.*/\1/')
  [ "$lo" -lt 39200 ] || continue
  ln -s "$f" "$dst/$(basename "$f")"; n=$((n + 1))
done
ln -sfn "$MEME_DATA/randao-mixes-all.txt" "$root/testdata/archive/randao-mixes-all.txt"
echo "linked $n body chunks and randao-mixes-all.txt into testdata/archive/"
