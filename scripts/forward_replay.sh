#!/usr/bin/env bash
# One-command forward replay past block 49195 (docs/EXECUTOR.md, "Forward replay script").
# Seeds the executor from the kept 46635 snapshot with --no-borrowed (no input is taken from the real commits), runs to --to, and prints
# the first stop block and reason and, on a state-root mismatch, the `words:` line and which words moved since the previous block.
# Static, read-only on the spec data; writes only into the new state dir and the log. Never run against the validator's own folders.
#
#   scripts/forward_replay.sh --data <spec/data> --snapshot <46635 snapshot file> [--to 49230] [--out DIR] [--guess LIST] [--bin PATH] [-- extra execute args]
#
# Needs: the chain export through at least --to in --data, and (for the day-20789 roll at 49177..49203)
# spec/data/tdh-account-weights-all-20789.json (or tdh-account-weights-20789.json). Without it the run stops at the apply block with
# `no data: TDH weights of day 20789`, by design.
set -u
DATA=""; SNAP=""; TO=49230; OUT=""; GUESS=""; BIN=""
while [ $# -gt 0 ]; do
  case "$1" in
    --data) DATA="$2"; shift 2;;
    --snapshot) SNAP="$2"; shift 2;;
    --to) TO="$2"; shift 2;;
    --out) OUT="$2"; shift 2;;
    --guess) GUESS="$2"; shift 2;;
    --bin) BIN="$2"; shift 2;;
    --) shift; break;;
    -h|--help) sed -n 2,12p "$0"; exit 0;;
    *) echo "unknown argument $1" >&2; exit 2;;
  esac
done
[ -n "$DATA" ] && [ -n "$SNAP" ] || { echo "usage: $0 --data <spec/data> --snapshot <46635 snapshot> [--to N] [--out DIR] [--guess LIST] [--bin PATH]" >&2; exit 2; }
[ -d "$DATA" ] || { echo "no such data dir: $DATA" >&2; exit 2; }
[ -f "$SNAP" ] || { echo "no such snapshot: $SNAP" >&2; exit 2; }
HERE="$(cd "$(dirname "$0")/.." && pwd)"
[ -n "$BIN" ] || BIN="$HERE/target/release/meme-node"
[ -x "$BIN" ] || { echo "build first: (cd $HERE && cargo build --release); or pass --bin" >&2; exit 2; }
[ -n "$OUT" ] || OUT="$(mktemp -d "${TMPDIR:-/tmp}/forward-replay.XXXXXX")"
mkdir -p "$OUT"; STATE="$OUT/state"
[ ! -e "$STATE" ] || { echo "$STATE exists; pass a fresh --out" >&2; exit 2; }
LOG="$OUT/replay.log"; REPORT="$OUT/report.json"
ARGS=(execute --data "$DATA" --snapshot "$SNAP" --state-dir "$STATE" --from 46635 --to "$TO" --no-borrowed --report "$REPORT" -v)
[ -z "$GUESS" ] || ARGS+=(--guess "$GUESS")
ARGS+=("$@")
echo "+ $BIN ${ARGS[*]}" | tee "$LOG"
"$BIN" "${ARGS[@]}" >>"$LOG" 2>&1
RC=$?
echo "== exit code $RC; full log $LOG; report $REPORT"
echo "== last matched block:"
grep -E '^\[execute\] [0-9]+ ok' "$LOG" | tail -1 || true
echo "== run summary:"
grep -E '^snapshot [0-9]+ ' "$LOG" || echo "(no summary line: the run ended with an error, see below)"
echo "== first stop (block and reason):"
STOP="$(grep -m1 -E 'FIRST DIVERGENCE|^Error|unsupported:|no data:|GAP|Gap' "$LOG")"
if [ -n "$STOP" ]; then echo "$STOP"; else echo "(none: every block through $TO matched)"; fi
echo "== [day-roll] lines:"; grep -E '\[day-roll\]' "$LOG" | head -20 || true
if grep -q 'ROOT MISMATCH' "$LOG"; then
  echo "== state-root mismatch, words diff:"
  grep -m1 -A1 'ROOT MISMATCH' "$LOG"
  grep -m1 -E 'differing 0901 keys|fee payer model' "$LOG" || true
fi
exit $RC
