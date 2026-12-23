#!/bin/sh
# One block, official executor vs `meme-node execute`: prints per family:key-length equal / differs / only-in-one counts (no keys, no values).
# Usage: sh tools/official-harness/compare.sh HEIGHT   (HEIGHT must lie in the range the harness reaches, see docs/OFFICIAL-ANSWER-KEY.md)
# Env: MEME_NODE (built binary), SPEC (spec data branch clone), WORK (scratch dir, default /tmp/answer-key). Needs run.sh's variables too.
set -e
H=${1:?height}
HERE=$(dirname "$0")
WORK=${WORK:-/tmp/answer-key}; mkdir -p "$WORK"
SPEC=${SPEC:-/mnt/project-files/scratch/src/spec-data}
MEME_NODE=${MEME_NODE:-target/release/meme-node}
sh "$HERE/run.sh" "$H" --quiet --dump-h "$H" --dump-dir "$WORK" | tail -3
rm -rf "$WORK/exec-state"
EXEC_OPS_DUMP_H=$H EXEC_OPS_DUMP="$WORK/ours-ops-$H.jsonl" "$MEME_NODE" execute --data "$SPEC/spec/data" --state-dir "$WORK/exec-state" --from 37414 --to "$H" | tail -3
python3 "$HERE/../../scripts/diff_official.py" "$WORK/official-ops-$H.jsonl" "$WORK/ours-ops-$H.jsonl" --first 10
