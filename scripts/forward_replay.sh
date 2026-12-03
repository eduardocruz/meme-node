#!/usr/bin/env bash
# One-command forward replay past block 49195 (docs/EXECUTOR.md, "Forward replay script").
# Seeds the executor from the kept 46635 snapshot with --no-borrowed (no input is taken from the real commits), runs to --to, and prints
# the first stop block and reason and, on a state-root mismatch, the `words:` line and which words moved since the previous block.
# Static, read-only on the spec data; writes only into the new state dir and the log. Never run against the validator's own folders.
#
#   scripts/forward_replay.sh --data <spec/data> --snapshot <46635 snapshot file> [--to 49230] [--out DIR] [--guess LIST] [--bin PATH] [-- extra execute args]
#
# Needs: the chain export through at least --to in --data, and (for the day-20789 roll at 49177..49203)
# spec/data/tdh-account-weights-all-20789.json (or tdh-account-weights-20789.json) and tdh-wallet-leaves-20789.json (both committed in the spec repo since V96). Without it the run stops at the apply block with
# `no data: TDH weights of day 20789`, by design.
set -u
DATA=""; SNAP=""; TO=49230; OUT=""; GUESS=""; BIN=""; ALLOW_MISSING=0
while [ $# -gt 0 ]; do
  case "$1" in
    --data) DATA="$2"; shift 2;;
    --snapshot) SNAP="$2"; shift 2;;
    --to) TO="$2"; shift 2;;
    --out) OUT="$2"; shift 2;;
    --guess) GUESS="$2"; shift 2;;
    --bin) BIN="$2"; shift 2;;
    --allow-missing) ALLOW_MISSING=1; shift;;
    --) shift; break;;
    -h|--help) sed -n 2,12p "$0"; exit 0;;
    *) echo "unknown argument $1" >&2; exit 2;;
  esac
done
[ -n "$DATA" ] && [ -n "$SNAP" ] || { echo "usage: $0 --data <spec/data> --snapshot <46635 snapshot> [--to N] [--out DIR] [--guess LIST] [--bin PATH]" >&2; exit 2; }
[ -d "$DATA" ] || { echo "no such data dir: $DATA" >&2; exit 2; }
[ -f "$SNAP" ] || { echo "no such snapshot: $SNAP" >&2; exit 2; }
# --- preflight: the day-20789 inputs. This script NEVER fetches anything: the Ethereum/Tor/TDH fetches below need Eduardo's typed approval. ---
MISSING=0
for f in tdh-account-weights-all-20789.json tdh-wallet-leaves-20789.json; do
  if [ ! -s "$DATA/$f" ]; then echo "MISSING: $DATA/$f" >&2; MISSING=1; fi
done
if [ "$MISSING" = 1 ]; then
  cat >&2 <<EOT

The replay past the day-20789 roll (blocks 49177..49203) needs both files above in spec/data. Since V96 (spec PR 180) BOTH ARE COMMITTED in the spec repo: update your spec clone (git pull --ff-only) and point --data at its spec/data; no Tor or Ethereum fetch is needed for day 20789.
Note: the committed 20787..20790 wallet leaves do NOT hash to the chain's wallet_root (matches_chain_wallet_root false), so a root mismatch at the rating or vote scan may be the table's.
Only if the files cannot be had that way, produce them in the spec repo (each step needs Eduardo's typed approval; this script does not run them):
  1. python3 -I tools/eth_days_fetch.py plan                      # which days are final and not yet committed (read-only RPC)
  2. python3 -I tools/eth_days_fetch.py fetch 20789 20789         # headers, logs, proofs for day 20789 into data/ (public Ethereum RPC)
  3. python3 -I tools/tdh_derive_days.py <OUT_DIR> --days 20789 20789 --write-data
       -> writes data/tdh-account-weights-all-20789.json, data/tdh-wallet-leaves-20789.json (format 1, V96) and the identity files
Without them the run stops at the apply block with 'no data: TDH weights of day 20789' or at the first rating-scan step with the named 'wallet-leaves' Gap.
Pass --allow-missing to run anyway (it then stops at that named Gap, which is itself the check up to the roll).
EOT
  [ "$ALLOW_MISSING" = 1 ] || exit 3
fi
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
# publish only summary.json to the dashboard's input folder: temp file + rename, nothing else is copied
if [ -s "$OUT/summary.json" ]; then
  DD="${HOME:-}/.meme-watcher/dashboard-data"
  if [ -n "${HOME:-}" ] && mkdir -p "$DD" 2>/dev/null && cp "$OUT/summary.json" "$DD/.summary.json.tmp.$$" 2>/dev/null && mv -f "$DD/.summary.json.tmp.$$" "$DD/summary.json" 2>/dev/null; then
    echo "== summary.json copied to the dashboard folder (~/.meme-watcher/dashboard-data/summary.json)"
  else
    rm -f "$DD/.summary.json.tmp.$$" 2>/dev/null
    echo "== note: dashboard folder ~/.meme-watcher/dashboard-data not writable, summary.json not copied"
  fi
fi
echo "== summary.json ($OUT/summary.json, schema in docs/EXECUTOR.md):"
[ -s "$OUT/summary.json" ] && cat "$OUT/summary.json" || echo "(not written: the run ended with an error before the report)"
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
