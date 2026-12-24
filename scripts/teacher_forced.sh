#!/usr/bin/env bash
# Teacher-forced differential, official executor vs ours, from a valid snapshot to the tip (docs/DIFF-60141-TIP.md). No secrets: every path comes from the environment.
#
#   scripts/teacher_forced.sh official TO     the official harness (tools/official-harness) from SNAP to TO, `--continue`, one TFOPS2 dump of every block's write set
#   scripts/teacher_forced.sh ours TO         `meme-node execute` with EXEC_TEACHER: our executor on each block from the OFFICIAL pre-state, one JSON line per block
#   scripts/teacher_forced.sh summary         scripts/tf_summary.py over the lines (counts JSON, per-block TSV, markdown tables)
#
# Environment (defaults in brackets):
#   WORK        scratch folder for the dump, the lines and the state dir        [/tmp/tf]
#   DATA        replay data (bodies-all, roster / TDH files)                    [/mnt/project-files/scratch/replay-data]
#   SNAP        6529STATE1 snapshot at FROM                                      [/mnt/project-files/scratch/snaps/valid-60140.snap.gz]
#   FROM        the snapshot's height                                            [60140]
#   RESUME      exec-resume.json of our own state at FROM (roster lists)         [/mnt/project-files/scratch/state-n/exec-resume.json]
#   RESUME_DAYS days whose roster list is rebuilt from RESUME                    [20792]
#   TDH_DAYS    days with a wallet-leaf list (own lists 20787..20791, then derived lists) [20787 20788 20789 20790 20791 20792 ...]
#   GENESIS_DIR the private import files (never committed): identities, waves and handleFixes-<keccak256> (the rule-13 corrections file, cut out of a release binary [0.31.6] by its hash) [/mnt/project-files/private/genesis]
#   HARNESS, MEME_BIN, SPEC_MAIN
export EXEC_TEACHER_SKIP_UNCODED=1
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="${WORK:-/tmp/tf}"; DATA="${DATA:-/mnt/project-files/scratch/replay-data}"
SNAP="${SNAP:-/mnt/project-files/scratch/snaps/valid-60140.snap.gz}"; FROM="${FROM:-60140}"
RESUME="${RESUME:-/mnt/project-files/scratch/state-n/exec-resume.json}"; RESUME_DAYS="${RESUME_DAYS:-20792}"
GENESIS_DIR="${GENESIS_DIR:-/mnt/project-files/private/genesis}"
HARNESS="${HARNESS:-/tmp/claude-0/official-target/release/official-harness}"
MEME_BIN="${MEME_BIN:-${CARGO_TARGET_DIR:-$HERE/target}/release/meme-node}"
SPEC_MAIN="${SPEC_MAIN:-/mnt/project-files/scratch/src/spec-main}"
TDH_DAYS="${TDH_DAYS:-20787 20788 20789 20790 20791 20792}"
mkdir -p "$WORK"
cmd="${1:-}"; shift || true
case "$cmd" in
official)
  TO="${1:?TO}"
  M="$HERE/testdata"
  R=""; for d in 20784 20786 20787 20788; do R="$R,$DATA/roster-current-$d.json"; done
  T=""; for d in $TDH_DAYS; do f="$DATA/tdh-wallet-leaves-own-$d.json"; [ -e "$f" ] || f="$DATA/tdh-wallet-leaves-$d.json"; T="$T,$f"; done
  exec "$HARNESS" --snapshot "$SNAP" --bodies "$DATA/bodies-all" --schedule "$M/state-full/schedule-v1-v19.bin" --canonical "$SPEC_MAIN/spec/data/canonical-chain.txt" \
    --genesis "$M/genesis" --roster-json "${R#,}" --tdh-real "${T#,}" --tdh-dummy --identities "$GENESIS_DIR/identities" --waves "$GENESIS_DIR/waves" --import-files "$(ls "$GENESIS_DIR"/handleFixes-* | tr '\n' ',' | sed 's/,$//')" \
    --roster-resume "$RESUME" --roster-resume-days "$RESUME_DAYS" --to "$TO" --continue --quiet --dump-all "$WORK/official.ops.gz" > "$WORK/official.log" 2> "$WORK/official.err";;
ours)
  TO="${1:?TO}"
  rm -rf "$WORK/state-ours"
  exec env MEME_IDENTITIES_FILE="$GENESIS_DIR/identities" MEME_WAVES_FILE="$GENESIS_DIR/waves" MEME_SPEC_DATA="$DATA" EXEC_CONTINUE=1 EXEC_ROSTERS_FROM="$RESUME" \
    EXEC_TEACHER="$WORK/official.ops.gz" EXEC_TEACHER_OUT="$WORK/ours.jsonl" \
    "$MEME_BIN" execute --data "$DATA" --from "$FROM" --to "$TO" --snapshot "$SNAP" --state-dir "$WORK/state-ours" --no-borrowed > "$WORK/ours.log" 2> "$WORK/ours.err";;
summary)
  exec python3 "$HERE/scripts/tf_summary.py" "$WORK/ours.jsonl" --json "$WORK/counts.json" --tsv "$WORK/blocks.tsv.gz";;
*) sed -n 2,19p "$0"; exit 2;;
esac
