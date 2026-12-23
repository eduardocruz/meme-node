#!/usr/bin/env bash
# Ledger replay in a cloud container, from the pinned seed (docs/CLOUD-REPLAY.md). No secrets in this file: every path comes from the environment.
#
#   scripts/cloud_replay.sh data                     build REPLAY_DATA (spec repo main spec/data + the data/chain-exports branch on top)
#   scripts/cloud_replay.sh genesis                  cut the two private import files out of an archived release binary (LFS), never running it
#   scripts/cloud_replay.sh run  FROM TO [LABEL]     replay FROM..=TO; FROM=37414 uses the pinned seed, any other FROM needs SNAPSHOT=<file at FROM>
#   scripts/cloud_replay.sh snap STATE_DIR HEIGHT OUT.snap.gz   write a 6529STATE1 snapshot of a finished run's state dir
#
# Environment (defaults in brackets):
#   WORK          scratch root, big files only (a network mount is fine)   [/mnt/project-files/scratch]
#   GENESIS_DIR   private folder holding `identities` and `waves`          [/mnt/project-files/private/genesis]  (never in a repo)
#   REPLAY_DATA   the data folder passed to `execute --data`               [$WORK/replay-data]
#   MEME_BIN      meme-node binary                                         [$CARGO_TARGET_DIR/release/meme-node or target/release/meme-node]
#   SPEC_REPO     for `data`/`genesis`: https clone URL of the private spec repo [https://github.com/eduardocruz/6529-validator-binary.git]
#   SNAPSHOT      seed snapshot file for `run` when FROM != 37414
#   EXTRA_ENV     extra "VAR=val ..." for the run (EXEC_* diagnostics)
# `run` sets EXEC_CONTINUE=1 EXEC_FACTS=1 EXEC_TDH_DUMP=1 and MEME_SPEC_DATA=$REPLAY_DATA unless already set. Output: $WORK/logs/<LABEL>.{log,err}, state dir $WORK/state-<LABEL>.
set -euo pipefail
WORK="${WORK:-/mnt/project-files/scratch}"
GENESIS_DIR="${GENESIS_DIR:-/mnt/project-files/private/genesis}"
REPLAY_DATA="${REPLAY_DATA:-$WORK/replay-data}"
SPEC_REPO="${SPEC_REPO:-https://github.com/eduardocruz/6529-validator-binary.git}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MEME_BIN="${MEME_BIN:-${CARGO_TARGET_DIR:-$HERE/target}/release/meme-node}"
cmd="${1:-}"; shift || true
case "$cmd" in
data)
  # No symlinks: a network mount may refuse them. Copies of public data only.
  mkdir -p "$WORK/src"; cd "$WORK/src"
  [ -d spec-main ] || GIT_LFS_SKIP_SMUDGE=1 git clone --depth 1 "$SPEC_REPO" spec-main
  [ -d spec-data ] || GIT_LFS_SKIP_SMUDGE=1 git clone --depth 1 --branch data/chain-exports "$SPEC_REPO" spec-data
  rm -rf "$REPLAY_DATA"; mkdir -p "$REPLAY_DATA"
  cp -r spec-main/spec/data/. "$REPLAY_DATA"/ && cp -r spec-data/spec/data/. "$REPLAY_DATA"/
  echo "replay data: $REPLAY_DATA ($(du -sh "$REPLAY_DATA" | cut -f1))";;
genesis)
  # Needs ~215 MB for the binary; it is deleted afterwards and never executed.
  BIN_REL="${BIN_REL:-validator-0.29.0/validator}"
  cd "$WORK/src/spec-main"
  git lfs pull --include="$BIN_REL"
  mkdir -p "$GENESIS_DIR"; chmod 700 "$GENESIS_DIR" 2>/dev/null || true
  [ -e "$GENESIS_DIR/identities" ] || "$MEME_BIN" identities-check --extract-from "$BIN_REL" --out "$GENESIS_DIR/identities"
  [ -e "$GENESIS_DIR/waves" ] || "$MEME_BIN" waves-check --extract-from "$BIN_REL" --out "$GENESIS_DIR/waves"
  chmod 600 "$GENESIS_DIR/identities" "$GENESIS_DIR/waves" 2>/dev/null || true
  rm -f "$BIN_REL"
  ls -l "$GENESIS_DIR";;
run)
  FROM="${1:?FROM}"; TO="${2:?TO}"; LABEL="${3:-$FROM-$TO}"
  [ -s "$GENESIS_DIR/identities" ] && [ -s "$GENESIS_DIR/waves" ] || { echo "missing $GENESIS_DIR/{identities,waves}: run '$0 genesis'" >&2; exit 2; }
  mkdir -p "$WORK/logs"
  ARGS=(execute --data "$REPLAY_DATA" --from "$FROM" --to "$TO" --state-dir "$WORK/state-$LABEL" --report "$WORK/logs/$LABEL.report.json")
  if [ "$FROM" != 37414 ]; then [ -f "${SNAPSHOT:-}" ] || { echo "FROM=$FROM needs SNAPSHOT=<6529STATE1 file at $FROM>" >&2; exit 2; }; ARGS+=(--snapshot "$SNAPSHOT"); fi
  [ -e "$WORK/state-$LABEL" ] && { echo "$WORK/state-$LABEL exists: pick another LABEL or delete it" >&2; exit 2; }
  START=$(date +%s)
  set +e
  env MEME_IDENTITIES_FILE="$GENESIS_DIR/identities" MEME_WAVES_FILE="$GENESIS_DIR/waves" MEME_SPEC_DATA="${MEME_SPEC_DATA:-$REPLAY_DATA}" \
      EXEC_CONTINUE="${EXEC_CONTINUE:-1}" EXEC_FACTS="${EXEC_FACTS:-1}" EXEC_TDH_DUMP="${EXEC_TDH_DUMP:-1}" ${EXTRA_ENV:-} \
      "$MEME_BIN" "${ARGS[@]}" --save-resume > "$WORK/logs/$LABEL.log" 2> "$WORK/logs/$LABEL.err"
  rc=$?
  set -e
  echo "rc=$rc elapsed $(( $(date +%s) - START )) s  log $WORK/logs/$LABEL.log"
  grep -E '^snapshot |^FIRST DIVERGENCE|^no input|^peak RSS' "$WORK/logs/$LABEL.log" | cut -c1-600
  grep -E 'predicted writes by family' "$WORK/logs/$LABEL.err" | head -1 | cut -c1-400 || true;;
snap)
  ( cd "$HERE" && cargo build --release --example state_to_snapshot -q )
  "${CARGO_TARGET_DIR:-$HERE/target}/release/examples/state_to_snapshot" "$@";;
*) sed -n 2,20p "$0"; exit 2;;
esac
