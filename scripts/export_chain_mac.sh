#!/usr/bin/env bash
# One-step, read-only chain export for the 6529 spec repo (docs/EXPORT-MAC.md). Runs on the Mac, bash 3.2 compatible (no arrays, no bash-4 features).
#
#   scripts/export_chain_mac.sh --dry-run                  # print what would be read / requested / written, change nothing
#   scripts/export_chain_mac.sh                            # export everything past block 39199 into ./export-chain-<date>/
#
# What it does, in order (every step is read-only on the validator side):
#   1. copies the day files chain/<net>/blocks/<day>.seg (day >= 20785) and chain/<net>/state/*.snap|*.log to a temp dir, reads the COPIES
#   2. spec/tools/dump_bodies.py -> bodies and headers of every block at height >= 39200 (fork siblings included)
#   3. public GET routes only: /api/v1/cycles/<day> (cycle-<day>.json, own attribution removed), /api/v1/chain/roster (active-keys-<day>.json), /api/v1/status
#      (only to learn the operator's own PeerIds / onion / IPs for the deny list; not written)
#   4. state snapshot families and state commits after 38240 (same format as the 2026-11-28 export)
#   5. if the new blocks are contiguous with 39199: `meme-node execute --trace` over 37415..tip (the executor always restarts from the 37414 snapshot,
#      about 15 s for ~1800 blocks; it cannot resume from a later state) and keeps the matching prefix of the trace
#   6. redaction check (IPv4, IPv6, .onion, multiaddr, libp2p PeerIds, the deny list): aborts with exit 4 on a hit
#   7. spec/tools/ingest_export.py --dry-run over the result as a check, then a sha256 manifest
# It never runs validator, validator-app or lyrebird, never touches keys/, signer/, secrets/ or tor/, never POSTs, never pushes.
#
# Exit codes: 0 ok (or ingest LIMIT only); 1 ingest regression / conflict; 2 usage; 3 nothing new to export; 4 redaction hit (output renamed *.REFUSED);
#             5 preflight / environment error.
set -euo pipefail
export LC_ALL=C

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$HERE/.." && pwd)"
PY="$HERE/export_chain_mac.py"

CHAIN=""
PORT="33164"
SPEC=""
ARCH_DATA=""
OUT=""
FROM_HEIGHT="39200"
FROM_DAY="20785"        # first day file to copy and first cycle record to fetch (day of block 39199)
FIRST_CYCLE_DAY=""
STATE_AFTER="38240"
MEME_NODE=""
BUILD=0
DRY=0
NO_EXEC=0
NO_API=0
NO_STATE=0
NO_INGEST=0
KEEP_WORK=0
INGEST_ARGS=""
DENY_FILE=""
FIXTURE=""
DATE="$(date -u +%Y-%m-%d)"

usage() {
  cat <<'EOF'
usage: scripts/export_chain_mac.sh [options]

  --dry-run             print what would be read, requested and written; change nothing
  --chain DIR           the validator's chain/ folder (default: ~/Library/Application Support/6529-validator/chain); only this folder is read
  --port N              local API port (default 33164; `lsof -nP -iTCP -sTCP:LISTEN | grep validator` shows it)
  --spec DIR            checkout of 6529-validator-binary spec/ (needs tools/dump_bodies.py and tools/ingest_export.py); default: ./spec,
                        ../6529-validator-binary/spec, ~/6529-validator-binary/spec
  --archive-data DIR    committed spec/data to merge against (default: <spec>/data)
  --out DIR             output dir, must not exist or be empty (default: ./export-chain-<UTC date>)
  --from-height H       first block to export (default 39200)
  --from-day D          first day file to copy (default 20785)
  --first-cycle-day D   first cycle record to fetch (default: --from-day)
  --state-after N       export state commits with seq > N (default 38240, the last archived commit)
  --meme-node PATH      meme-node binary (default: <repo>/target/release/meme-node, then PATH)
  --build               cargo build --release first
  --no-exec             skip the executor trace        --no-api   skip cycle / roster routes      --no-state   skip state snapshot and commits
  --no-ingest           skip the ingest_export.py check
  --ingest-args "ARGS"  extra arguments for the ingest check, e.g. "--fast"
  --deny FILE           extra strings that must not appear in the output (one per line), e.g. your wallet if it must stay out
  --fixture DIR         test mode: a spec/data folder stands in for chain/ and for the API (see docs/EXPORT-MAC.md)
  --keep-work           keep the temp dir (copies of day files, logs); the deny list is always removed
  --selftest            run the helper's synthetic tests and exit
  -h, --help
EOF
}

die() { echo "error: $*" >&2; exit "${2:-5}"; }
note() { echo "[export] $*"; }

while [ $# -gt 0 ]; do
  case "$1" in
    --dry-run) DRY=1 ;;
    --chain) [ $# -ge 2 ] || die "--chain needs a value" 2; CHAIN="$2"; shift ;;
    --port) [ $# -ge 2 ] || die "--port needs a value" 2; PORT="$2"; shift ;;
    --spec) [ $# -ge 2 ] || die "--spec needs a value" 2; SPEC="$2"; shift ;;
    --archive-data) [ $# -ge 2 ] || die "--archive-data needs a value" 2; ARCH_DATA="$2"; shift ;;
    --out) [ $# -ge 2 ] || die "--out needs a value" 2; OUT="$2"; shift ;;
    --from-height) [ $# -ge 2 ] || die "--from-height needs a value" 2; FROM_HEIGHT="$2"; shift ;;
    --from-day) [ $# -ge 2 ] || die "--from-day needs a value" 2; FROM_DAY="$2"; shift ;;
    --first-cycle-day) [ $# -ge 2 ] || die "--first-cycle-day needs a value" 2; FIRST_CYCLE_DAY="$2"; shift ;;
    --state-after) [ $# -ge 2 ] || die "--state-after needs a value" 2; STATE_AFTER="$2"; shift ;;
    --meme-node) [ $# -ge 2 ] || die "--meme-node needs a value" 2; MEME_NODE="$2"; shift ;;
    --build) BUILD=1 ;;
    --no-exec) NO_EXEC=1 ;;
    --no-api) NO_API=1 ;;
    --no-state) NO_STATE=1 ;;
    --no-ingest) NO_INGEST=1 ;;
    --ingest-args) [ $# -ge 2 ] || die "--ingest-args needs a value" 2; INGEST_ARGS="$2"; shift ;;
    --deny) [ $# -ge 2 ] || die "--deny needs a value" 2; DENY_FILE="$2"; shift ;;
    --fixture) [ $# -ge 2 ] || die "--fixture needs a value" 2; FIXTURE="$2"; shift ;;
    --keep-work) KEEP_WORK=1 ;;
    --selftest) exec python3 -I "$PY" selftest ;;
    -h|--help) usage; exit 0 ;;
    *) usage >&2; die "unknown option: $1" 2 ;;
  esac
  shift
done

case "$FROM_HEIGHT$FROM_DAY$PORT$STATE_AFTER" in *[!0-9]*) die "--from-height, --from-day, --port and --state-after must be numbers" 2 ;; esac
[ -n "$FIRST_CYCLE_DAY" ] || FIRST_CYCLE_DAY="$FROM_DAY"
case "$FIRST_CYCLE_DAY" in ''|*[!0-9]*) die "--first-cycle-day must be a number" 2 ;; esac

abspath() { # existing dir -> physical path
  ( cd "$1" 2>/dev/null && pwd -P ) || return 1
}
abs_new() { # path that may not exist yet -> absolute path (parent must exist)
  local d b
  d="$(dirname "$1")"; b="$(basename "$1")"
  d="$(abspath "$d")" || die "parent of $1 does not exist"
  echo "$d/$b"
}
jget() { # file key -> value of a top-level key of a small JSON file
  python3 -I -c 'import json,sys; v=json.load(open(sys.argv[1])).get(sys.argv[2]); print("" if v is None else v)' "$1" "$2"
}
fsize() { wc -c < "$1" | tr -d ' '; }

command -v python3 >/dev/null 2>&1 || die "python3 not found"
[ -f "$PY" ] || die "helper missing: $PY"

# ---------------------------------------------------------------------------------------------------- locate inputs
if [ -z "$SPEC" ]; then
  for c in "$PWD/spec" "$REPO/../6529-validator-binary/spec" "$HOME/6529-validator-binary/spec"; do
    if [ -f "$c/tools/ingest_export.py" ]; then SPEC="$c"; break; fi
  done
fi
SPEC_OK=1
if [ -z "$SPEC" ] || [ ! -f "$SPEC/tools/dump_bodies.py" ] || [ ! -f "$SPEC/tools/ingest_export.py" ]; then
  SPEC_OK=0
  [ "$DRY" -eq 1 ] || die "spec checkout not found: pass --spec <6529-validator-binary>/spec (needs tools/dump_bodies.py and tools/ingest_export.py)"
else
  SPEC="$(abspath "$SPEC")"
fi
[ -n "$ARCH_DATA" ] || ARCH_DATA="${SPEC:-}/data"

if [ -z "$MEME_NODE" ]; then
  if [ -x "$REPO/target/release/meme-node" ]; then MEME_NODE="$REPO/target/release/meme-node"
  elif command -v meme-node >/dev/null 2>&1; then MEME_NODE="$(command -v meme-node)"
  fi
fi

DATA_FOLDER=""
if [ -n "$FIXTURE" ]; then
  [ -d "$FIXTURE/bodies-all" ] || die "--fixture DIR must be a spec/data folder (bodies-all/ missing)"
  FIXTURE="$(abspath "$FIXTURE")"
else
  [ -n "$CHAIN" ] || CHAIN="$HOME/Library/Application Support/6529-validator/chain"
  case "$(basename "$CHAIN")" in chain) ;; *) die "--chain must be the validator's chain/ folder (only chain/ is in scope), got: $CHAIN" ;; esac
  if [ -d "$CHAIN" ]; then
    CHAIN="$(abspath "$CHAIN")"; DATA_FOLDER="$(dirname "$CHAIN")"
  else
    [ "$DRY" -eq 1 ] || die "chain folder not found: $CHAIN"
  fi
fi

[ -n "$OUT" ] || OUT="./export-chain-$(date -u +%Y%m%d)"
OUT="$(abs_new "$OUT")"
CHECKS="${OUT}-checks"
if [ -n "$DATA_FOLDER" ]; then
  case "$OUT/" in "$DATA_FOLDER"/*) die "the output dir must not be inside the validator data folder (read-only rule)" ;; esac
fi
if [ "$DRY" -eq 0 ]; then
  if [ -e "$OUT" ] && [ -n "$(ls -A "$OUT" 2>/dev/null)" ]; then die "output dir exists and is not empty: $OUT (pick a new --out)"; fi
  [ ! -e "$CHECKS" ] || die "checks dir exists: $CHECKS"
fi

# ---------------------------------------------------------------------------------------------------- dry run
if [ "$DRY" -eq 1 ]; then
  echo "== export_chain_mac.sh --dry-run: nothing is copied, requested, run or written =="
  echo "date (UTC)      : $DATE"
  echo "spec checkout   : ${SPEC:-NOT FOUND (pass --spec)}$( [ "$SPEC_OK" -eq 1 ] || echo '   <- WOULD FAIL' )"
  echo "archive data    : $ARCH_DATA$( [ -d "$ARCH_DATA/bodies-all" ] || echo '   <- missing' )"
  echo "output dir      : $OUT   (checks and logs: $CHECKS)"
  echo "heights         : >= $FROM_HEIGHT; day files >= $FROM_DAY; cycle records from day $FIRST_CYCLE_DAY; state commits > $STATE_AFTER"
  echo
  echo "1. READ (read-only; the files are copied to a temp dir and the copies are parsed):"
  if [ -n "$FIXTURE" ]; then
    echo "  fixture $FIXTURE/bodies-all/*.txt.gz (heights >= $FROM_HEIGHT), cycle-*.json, roster-current-*.json, state-full/state-snapshot-37414.snap.gz"
  elif [ -d "$CHAIN" ]; then
    echo "  chain folder: $CHAIN (nothing else under $(dirname "$CHAIN") is opened; keys/ signer/ secrets/ tor/ are pruned from the search)"
    find "$CHAIN" \( -name keys -o -name signer -o -name secrets -o -name tor \) -prune -o -type f \( -name '*.seg' -o -name 'state-*.snap' -o -name 'state-*.log' \) -print0 2>/dev/null |
      while IFS= read -r -d '' f; do
        b="$(basename "$f")"; keep=0
        case "$b" in
          *.seg) d="${b%.seg}"; case "$d" in ''|*[!0-9]*) ;; *) [ "$d" -ge "$FROM_DAY" ] && keep=1 ;; esac ;;
          state-*.snap|state-*.log) case "$f" in */state/*) keep=1 ;; esac ;;
        esac
        [ "$keep" -eq 1 ] && echo "  read  ${f#"$CHAIN"/}  ($(fsize "$f") bytes)"
      done || true
  else
    echo "  chain folder not found: $CHAIN   <- WOULD FAIL"
  fi
  echo
  if [ "$NO_API" -eq 0 ]; then
    echo "2. GET (public routes only, http://127.0.0.1:$PORT, never /keys /session /chain/me /control, no POST):"
    echo "  /api/v1/status                (own PeerId / onion / IP strings -> in-memory deny list only; the body is not written)"
    echo "  /api/v1/chain/roster          -> spec/data/active-keys-<served day>.json, roster-current-<served day>.json"
    echo "  /api/v1/cycles/<day>          for day = $FIRST_CYCLE_DAY .. tip day + 1 -> spec/data/cycle-<day>.json (own flags / own key rows removed)"
  else
    echo "2. GET: skipped (--no-api)"
  fi
  echo
  echo "3. WRITE under $OUT/spec/data/ (nothing is written now):"
  echo "  bodies-all/bodies-$FROM_HEIGHT-<tip>.txt.gz     headers-$FROM_HEIGHT-<tip>.txt"
  [ "$NO_API" -eq 1 ] || echo "  cycle-<day>.json  active-keys-<day>.json  roster-current-<day>.json"
  [ "$NO_STATE" -eq 1 ] || echo "  state-full/state-snap-<commit>-families.txt  state-full/state-log-commits-<lo>-<hi>.jsonl.gz   (commits > $STATE_AFTER)"
  if [ "$NO_EXEC" -eq 0 ]; then
    echo "  executor-trace-37415-<last>.tsv.gz  executor-report-$DATE.json   (only if the new blocks are contiguous with $((FROM_HEIGHT - 1)))"
    echo "     via: ${MEME_NODE:-meme-node (NOT FOUND: --meme-node PATH or --build)} execute --data <staged spec/data> --state-dir <temp> --to <tip> --no-borrowed --trace <temp>"
  fi
  echo "  README-mac-export-$DATE.md  MANIFEST-mac-export-$DATE.sha256"
  echo
  echo "4. CHECKS: redaction scan (IPv4, IPv6, .onion, multiaddr, libp2p PeerId, deny list) -> abort on a hit; ingest_export.py --dry-run${INGEST_ARGS:+ $INGEST_ARGS}$( [ "$NO_INGEST" -eq 0 ] || echo ' (skipped: --no-ingest)' )"
  echo "5. NOT DONE HERE: git add / commit / push (see docs/EXPORT-MAC.md, 'Push')"
  exit 0
fi

# ---------------------------------------------------------------------------------------------------- real run
[ "$SPEC_OK" -eq 1 ] || die "spec checkout not found"
[ -d "$ARCH_DATA/bodies-all" ] || die "archive data not found: $ARCH_DATA (pass --archive-data)"
if [ "$BUILD" -eq 1 ]; then
  note "cargo build --release"
  ( cd "$REPO" && cargo build --release ) || die "cargo build failed"
  MEME_NODE="$REPO/target/release/meme-node"
fi
if [ "$NO_EXEC" -eq 0 ] && { [ -z "$MEME_NODE" ] || [ ! -x "$MEME_NODE" ]; }; then
  die "meme-node binary not found: build it (cargo build --release, or pass --build) or give --meme-node PATH, or use --no-exec"
fi

WORK="$(mktemp -d "${TMPDIR:-/tmp}/export-chain-mac.XXXXXX")"
DENY="$WORK/deny.txt"
cleanup() {
  rc=$?
  rm -f "$DENY" 2>/dev/null || true
  if [ "$KEEP_WORK" -eq 1 ]; then echo "[export] temp dir kept: $WORK (deny list removed)"; else rm -rf "$WORK"; fi
  case "$rc" in 0|3) ;; *) echo "[export] stopped with exit code $rc (rerun with --keep-work to inspect the temp dir)" >&2 ;; esac
}
trap cleanup EXIT
mkdir -p "$OUT/spec/data" "$CHECKS"
DATA="$OUT/spec/data"

note "output $OUT ; checks and logs $CHECKS ; spec $SPEC"

# ---- 1. copies (read-only on the source)
mkdir -p "$WORK/chain-copy" "$WORK/state-copy"
if [ -n "$FIXTURE" ]; then
  note "fixture mode: $FIXTURE stands in for chain/ and the API"
  if [ -f "$FIXTURE/state-full/state-snapshot-37414.snap.gz" ]; then gzip -dc "$FIXTURE/state-full/state-snapshot-37414.snap.gz" > "$WORK/state-copy/state-fixture.snap"; fi
else
  note "copying day files >= $FROM_DAY and state files from $CHAIN (read-only)"
  find "$CHAIN" \( -name keys -o -name signer -o -name secrets -o -name tor \) -prune -o -type f \( -name '*.seg' -o -name 'state-*.snap' -o -name 'state-*.log' \) -print0 > "$WORK/files.nul"
  NSEG=0; NSTATE=0
  while IFS= read -r -d '' f; do
    b="$(basename "$f")"; rel="${f#"$CHAIN"/}"
    case "$b" in
      *.seg)
        d="${b%.seg}"
        case "$d" in ''|*[!0-9]*) continue ;; esac
        [ "$d" -ge "$FROM_DAY" ] || continue
        mkdir -p "$WORK/chain-copy/$(dirname "$rel")"; cp -p "$f" "$WORK/chain-copy/$rel"; NSEG=$((NSEG + 1)) ;;
      state-*.snap|state-*.log)
        case "$f" in */state/*) cp -p "$f" "$WORK/state-copy/$(echo "$rel" | tr '/' '_')"; NSTATE=$((NSTATE + 1)) ;; esac ;;
    esac
  done < "$WORK/files.nul"
  note "copied $NSEG day file(s), $NSTATE state file(s)"
  [ "$NSEG" -gt 0 ] || die "no day file >= $FROM_DAY found under $CHAIN"
fi

# ---- 2. blocks
if [ -n "$FIXTURE" ]; then
  python3 -I "$PY" blocks --from-jsonl-dir "$FIXTURE" --first "$FROM_HEIGHT" --out "$OUT" --summary "$WORK/blocks.json"
else
  python3 -I "$SPEC/tools/dump_bodies.py" "$WORK/chain-copy" "$FROM_HEIGHT" 999999999 > "$WORK/bodies.jsonl"
  python3 -I "$PY" blocks --bodies "$WORK/bodies.jsonl" --first "$FROM_HEIGHT" --out "$OUT" --summary "$WORK/blocks.json"
fi
COUNT="$(jget "$WORK/blocks.json" count)"
if [ "$COUNT" = "0" ]; then
  echo "[export] no block at height >= $FROM_HEIGHT yet: nothing to export" >&2
  rm -rf "$OUT" "$CHECKS"
  exit 3
fi
LO="$(jget "$WORK/blocks.json" lo)"; HI="$(jget "$WORK/blocks.json" hi)"; TIPDAY="$(jget "$WORK/blocks.json" tip_day)"; CONTIG="$(jget "$WORK/blocks.json" contiguous)"

# ---- 3. API
if [ "$NO_API" -eq 0 ]; then
  : > "$DENY"; chmod 600 "$DENY"
  if [ -n "$FIXTURE" ]; then
    python3 -I "$PY" api --fixture "$FIXTURE" --first-day "$FIRST_CYCLE_DAY" --tip-day "$TIPDAY" --out "$OUT" --summary "$WORK/api.json" --deny-out "$DENY" ${DENY_FILE:+--deny "$DENY_FILE"}
  else
    python3 -I "$PY" api --port "$PORT" --first-day "$FIRST_CYCLE_DAY" --tip-day "$TIPDAY" --out "$OUT" --summary "$WORK/api.json" --deny-out "$DENY" ${DENY_FILE:+--deny "$DENY_FILE"}
  fi
else
  : > "$DENY"; chmod 600 "$DENY"
  [ -z "$DENY_FILE" ] || cat "$DENY_FILE" >> "$DENY"
fi

# ---- 4. state
if [ "$NO_STATE" -eq 0 ]; then
  python3 -I "$PY" state --src "$WORK/state-copy" --out "$OUT" --after "$STATE_AFTER" --summary "$WORK/state.json"
fi

# ---- 5. merge into a staging copy (ingest_export.py, merge only) and execute
STAGE="$WORK/stage"
EXEC_NOTE="not run"
MERGE_RC=0
python3 -I "$SPEC/tools/ingest_export.py" --export "$OUT" --dry-run --no-checks --no-rescore --keep-stage --stage "$STAGE" --data-dir "$ARCH_DATA" --date "$DATE" \
  --deny "$DENY" > "$CHECKS/ingest-merge.log" 2>&1 || MERGE_RC=$?
note "staging merge (ingest_export.py --no-checks): exit $MERGE_RC (log: $CHECKS/ingest-merge.log)"
MREP="$STAGE/out/ingest-report-$DATE.json"
CAN_EXEC=0
if [ "$NO_EXEC" -eq 1 ]; then
  EXEC_NOTE="skipped (--no-exec)"
elif [ "$MERGE_RC" -ne 0 ] || [ ! -f "$MREP" ]; then
  EXEC_NOTE="skipped: the staging merge failed (exit $MERGE_RC), see ingest-merge.log"
else
  VERDICT="$(python3 -I "$PY" merge-verdict --report "$MREP" --first "$FROM_HEIGHT")"
  case "$VERDICT" in
    OK*) CAN_EXEC=1; EXEC_TO="${VERDICT#OK }" ;;
    *) EXEC_NOTE="skipped: ${VERDICT#NO }" ;;
  esac
fi
if [ "$CAN_EXEC" -eq 1 ]; then
  note "meme-node execute over 37415..$EXEC_TO (restarts from the 37414 snapshot)"
  EXEC_RC=0
  "$MEME_NODE" execute --data "$STAGE/spec/data" --state-dir "$WORK/exec-state" --to "$EXEC_TO" --no-borrowed \
    --trace "$WORK/trace-raw.tsv.gz" --report "$WORK/exec-report.json" > "$CHECKS/execute.log" 2>&1 || EXEC_RC=$?
  if [ -f "$WORK/trace-raw.tsv.gz" ]; then
    python3 -I "$PY" trace-trim --trace "$WORK/trace-raw.tsv.gz" --report "$WORK/exec-report.json" --out "$OUT" --date "$DATE" --summary "$WORK/trace.json" \
      --archive-trace "$ARCH_DATA/executor-trace-37415-39199.tsv.gz"
    TFILE="$(jget "$WORK/trace.json" file)"
    if [ -n "$TFILE" ]; then
      python3 -I "$STAGE/spec/tools/executor_trace_check.py" "$DATA/$TFILE" > "$CHECKS/executor-trace-check.log" 2>&1 || true
      TL="$(tail -n 1 "$CHECKS/executor-trace-check.log")"
      EXEC_NOTE="exit $EXEC_RC; ${TL##*/}"
    else
      EXEC_NOTE="exit $EXEC_RC; no matching row"
    fi
    [ "$EXEC_RC" -eq 0 ] || EXEC_NOTE="$EXEC_NOTE; the executor stopped at a divergence, see executor-report-$DATE.json and $CHECKS/execute.log"
  else
    EXEC_NOTE="exit $EXEC_RC; no trace written, see $CHECKS/execute.log"
  fi
fi
note "executor: $EXEC_NOTE"

# ---- 6. README
APICYC="not fetched"; APIROS=""
if [ -f "$WORK/api.json" ]; then
  APICYC="$(python3 -I "$PY" describe --kind api --file "$WORK/api.json")"
  APIROS="$(jget "$WORK/api.json" roster_day)"
fi
STATENOTE="not exported"
if [ -f "$WORK/state.json" ]; then STATENOTE="$(python3 -I "$PY" describe --kind state --file "$WORK/state.json")"; fi
cat > "$DATA/README-mac-export-$DATE.md" <<EOF
# Mac read-only export, $DATE (blocks past $((FROM_HEIGHT - 1)))

Produced by meme-node \`scripts/export_chain_mac.sh\` (read-only; docs/EXPORT-MAC.md). Public chain data only; the output was scanned for IPv4/IPv6, onion hosts, multiaddrs, libp2p PeerIds and the operator's own PeerIds before it was written out.

- \`bodies-all/bodies-$LO-$HI.txt.gz\`, \`headers-$LO-$HI.txt\`: every block record at height >= $FROM_HEIGHT (fork siblings included), heights $LO..$HI, tip day $TIPDAY, contiguous from $FROM_HEIGHT: $CONTIG. Source: \`tools/dump_bodies.py\` on copies of \`chain/<net>/blocks/<day>.seg\` for days >= $FROM_DAY.
- API: $APICYC. Roster served for day ${APIROS:-none}. Routes: \`GET /api/v1/cycles/<day>\`, \`GET /api/v1/chain/roster\` (active-keys-<day>.json = key ids with active=true, sorted, no 0x). The records keep public accounts, weights and roots as served; own flags, the node's own key rows and \`weight_own_node\` are neutralised.
- State: $STATENOTE. Source: copies of \`chain/<net>/state/state-*.snap\` and \`state-*.log\`.
- Executor: $EXEC_NOTE. \`meme-node execute --no-borrowed --trace\` over 37415..tip; the file keeps the rows up to the first mismatch only.
EOF

# ---- 7. redaction gate, ingest check, manifest
note "redaction check"
RC=0
python3 -I "$PY" redact-check --root "$OUT" --deny "$DENY" || RC=$?
if [ "$RC" -ne 0 ]; then
  rm -f "$DENY"
  mv "$OUT" "$OUT.REFUSED" 2>/dev/null || true
  echo "[export] REFUSED: the output matched a privacy pattern. It was renamed to $OUT.REFUSED; do not push it. Fix the source (or add --deny strings) and run again." >&2
  exit 4
fi

INGEST_RC=0
if [ "$NO_INGEST" -eq 0 ]; then
  note "ingest_export.py --dry-run over the export (this can take several minutes; use --ingest-args \"--fast\" to skip the slow checks)"
  # shellcheck disable=SC2086
  python3 -I "$SPEC/tools/ingest_export.py" --export "$OUT" --dry-run --keep-stage --stage "$WORK/stage-check" --data-dir "$ARCH_DATA" --date "$DATE" --deny "$DENY" $INGEST_ARGS \
    > "$CHECKS/ingest-check.log" 2>&1 || INGEST_RC=$?
  cp "$WORK/stage-check/out/ingest-report-$DATE".* "$CHECKS/" 2>/dev/null || true
  tail -n 25 "$CHECKS/ingest-check.log" | sed 's/^/  | /'
  case "$INGEST_RC" in
    0) note "ingest check: clean (exit 0)" ;;
    3) note "ingest check: exit 3 = no regression, but some check could not run on the extended range (LIMIT); read $CHECKS/ingest-report-$DATE.md" ;;
    *) note "ingest check: exit $INGEST_RC = regression, conflict, refused file or chain gap; read $CHECKS/ingest-report-$DATE.md" ;;
  esac
else
  note "ingest check skipped (--no-ingest)"
fi

python3 -I "$PY" manifest --out "$OUT" --date "$DATE"
python3 -I "$PY" redact-check --root "$OUT" --deny "$DENY" || { mv "$OUT" "$OUT.REFUSED"; die "final redaction check failed" 4; }
rm -f "$DENY"

echo
note "done. Export: $OUT/spec/data  ($(find "$OUT" -type f | wc -l | tr -d ' ') files; manifest spec/data/MANIFEST-mac-export-$DATE.sha256)"
note "verify : (cd \"$OUT\" && shasum -a 256 -c spec/data/MANIFEST-mac-export-$DATE.sha256)"
note "NOT pushed. Push step: docs/EXPORT-MAC.md, section 'Push'."
case "$MERGE_RC" in 0|3) ;; *) note "WARNING: the staging merge reported a problem (exit $MERGE_RC, $CHECKS/ingest-merge.log); do not push before reading it"; INGEST_RC=1 ;; esac
case "$INGEST_RC" in 0|3) exit 0 ;; *) exit 1 ;; esac
