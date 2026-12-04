#!/usr/bin/env bash
# Mac runbook: everything that waits on the Mac, in order, as numbered steps with one PASS / FAIL / DRY / SKIP line each.
#
#   scripts/mac_runbook.sh [--apply] [--fetch-tor] [--steps 1,2,3,4,5,6] [--repo DIR] [--spec DIR (the spec dir holding tools/ and data/)] [--data DIR] [--snapshot FILE]
#                          [--to N] [--canonical FILE] [--port N] [--out DIR] [--help]
#
# DRY-RUN BY DEFAULT: without --apply it prints every command it would run and runs nothing that changes state (read-only checks of step 1 still run).
#
#   1 preflight   clean clone of origin/main (default ~/Code/meme-node-main), tools present, the kept 46635 snapshot, the spec data folder.
#   2 tor fetch   the read-only public-Ethereum fetch for day 20789 and the TDH derivation (spec tools/eth_days_fetch.py plan / fetch 20789 20789,
#                 tools/tdh_derive_days.py --days 20789 20789 --write-data). It needs Eduardo's typed approval: it runs ONLY with --apply AND --fetch-tor AND the
#                 environment variable TOR_FETCH_APPROVED_BY_EDUARDO=yes; otherwise it only prints the commands. Traffic goes through the Meme Watcher's OWN
#                 Tor SOCKS port 127.0.0.1:9251 (never the official validator's Tor). If the derivation prints FAIL (as day 20788 did) the script STOPS and
#                 reports: the files are then hand-written, flagged derived_not_checked_against_chain, and that is a decision for a person, not for this script.
#   3 replay      scripts/forward_replay.sh past block 49195 (summary.json is copied to ~/.meme-watcher/dashboard-data/ by that script).
#   4 dashboard   git pull --ff-only, cargo build --release, restart the dashboard (http://127.0.0.1:6529/) from the repo with --canonical. Only with --apply.
#   6 live check  read-only: ~/.meme-watcher/live-status.json (written by the Meme Watcher follower) must say state following/behind and be under 2 minutes old,
#                 and GET http://127.0.0.1:6540/ and http://127.0.0.1:6529/api/report must answer. Never starts, stops or restarts the follower. Runs in dry-run too.
#   5 package     scripts/package_mac_app.sh: builds dist/Meme Watcher.app and the 0.2.0 archive. No Developer ID signing (the packager's default ad-hoc
#                 signature only), no notarization, no release.sh, no tag, no publish.
#
# HARD RULES, enforced below by `guard` on every command and path before anything runs:
#   * never run, stop, signal or read the official validator / validator-app / lyrebird or the installed app's copies;
#   * never touch keys/ signer/ secrets/ tor/ of the official install; of ~/Library/Application Support/6529-validator only chain/ may be read (read-only);
#   * no launchd / launchctl / systemd / cron, no shell-profile edits, no release.sh, no --publish, no git tag or push.
# Writes: the temp state dir of the replay, ~/.meme-watcher/dashboard-data/summary.json, ~/.meme-watcher/dashboard.pid and dashboard.log, the repo's target/ and dist/.
set -u

APPLY=0; FETCH_TOR=0; STEPS="1,2,3,4,5,6"
REPO="${HOME:-}/Code/meme-node-main"; SPEC=""; DATA=""; SNAP=""; TO=49230; CANON=""; PORT=6529; OUT=""
TOR_SOCKS="127.0.0.1:9251"
usage() { sed -n '2,29p' "$0"; }
while [ $# -gt 0 ]; do
  case "$1" in
    --apply) APPLY=1; shift ;;
    --fetch-tor) FETCH_TOR=1; shift ;;
    --steps) STEPS="${2:?}"; shift 2 ;;
    --repo) REPO="${2:?}"; shift 2 ;;
    --spec) SPEC="${2:?}"; shift 2 ;;
    --data) DATA="${2:?}"; shift 2 ;;
    --snapshot) SNAP="${2:?}"; shift 2 ;;
    --to) TO="${2:?}"; shift 2 ;;
    --canonical) CANON="${2:?}"; shift 2 ;;
    --port) PORT="${2:?}"; shift 2 ;;
    --out) OUT="${2:?}"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done
[ -n "${HOME:-}" ] || { echo "HOME is not set" >&2; exit 2; }
[ -n "$SPEC" ] || SPEC="$HOME/Code/6529-validator-binary/spec"
[ -n "$DATA" ] || DATA="$SPEC/data"
[ -n "$CANON" ] || CANON="$DATA/canonical-forks.txt"
WATCHER="$HOME/.meme-watcher"

mode() { if [ "$APPLY" = 1 ]; then echo APPLY; else echo DRY-RUN; fi; }
echo "== mac_runbook: $(mode) (steps $STEPS; repo $REPO)"

# ---- guards -------------------------------------------------------------------------------------------------------------------
guard_cmd() {
  case "$*" in
    *validator-app*|*lyrebird*|*launchctl*|*launchd*|*LaunchAgents*|*systemctl*|*crontab*|*release.sh*|*--publish*|*"git tag"*|*"git push"*|*".zshrc"*|*".bash_profile"*|*".bashrc"*|*".profile"*)
      echo "REFUSED (hard rule): $*" >&2; exit 3 ;;
  esac
  case "$*" in */6529-validator/keys*|*/6529-validator/signer*|*/6529-validator/secrets*|*/6529-validator/tor*|*/6529-validator/validator*)
    echo "REFUSED (hard rule, official install): $*" >&2; exit 3 ;; esac
}
guard_path() {
  case "$1" in
    */6529-validator/keys|*/6529-validator/keys/*|*/6529-validator/signer|*/6529-validator/signer/*|*/6529-validator/secrets|*/6529-validator/secrets/*|*/6529-validator/tor|*/6529-validator/tor/*)
      echo "REFUSED (hard rule): path inside keys/ signer/ secrets/ tor/ of the official install: $1" >&2; exit 3 ;;
  esac
  case "$1" in */6529-validator|*/6529-validator/*) case "$1" in */6529-validator/chain|*/6529-validator/chain/*) ;; *) echo "REFUSED (hard rule): of the official data folder only chain/ may be used: $1" >&2; exit 3 ;; esac ;; esac
}
for p in "$REPO" "$SPEC" "$DATA" "$SNAP" "$CANON" "$OUT"; do [ -z "$p" ] || guard_path "$p"; done

# print the command; run it only with --apply
say() { guard_cmd "$@"; printf '+ %s\n' "$*"; }
run() { say "$@"; [ "$APPLY" = 1 ] || return 0; "$@"; }
pass() { echo "STEP $1: PASS  $2"; }
fail() { echo "STEP $1: FAIL  $2"; if [ "$APPLY" = 1 ]; then echo "stopped at step $1 (nothing after it was run)"; exit 1; fi; }
dry() { echo "STEP $1: DRY   $2"; }
skip() { echo "STEP $1: SKIP  $2"; }
want() { case ",$STEPS," in *",$1,"*) return 0 ;; *) return 1 ;; esac; }

find_snapshot() {
  [ -z "$SNAP" ] || { [ -f "$SNAP" ] && echo "$SNAP"; return; }
  local d f
  for d in "$WATCHER" "$HOME/Code" "$REPO" "$DATA"; do
    [ -d "$d" ] || continue
    f="$(find "$d" -maxdepth 4 -name '*46635*' \( -name '*.snap' -o -name '*.snap.gz' -o -name '*.snapshot' \) 2>/dev/null | head -1)"
    [ -z "$f" ] || { echo "$f"; return; }
  done
  return 1
}

# ---- 1 preflight (read-only checks; they run in dry-run too) ------------------------------------------------------------------------
if want 1; then
  ok=1; why=""
  for t in git cargo python3 bash; do command -v "$t" >/dev/null 2>&1 || { ok=0; why="$why missing tool $t;"; }; done
  if [ -d "$REPO/.git" ]; then
    up="$(git -C "$REPO" rev-parse --abbrev-ref '@{u}' 2>/dev/null || true)"
    [ "$up" = "origin/main" ] || { ok=0; why="$why $REPO does not track origin/main (tracks '${up:-nothing}');"; }
    [ -z "$(git -C "$REPO" status --porcelain 2>/dev/null)" ] || { ok=0; why="$why $REPO is not clean;"; }
  else ok=0; why="$why no clone at $REPO;"; fi
  [ -x "$REPO/scripts/forward_replay.sh" ] || [ -f "$REPO/scripts/forward_replay.sh" ] || { ok=0; why="$why scripts/forward_replay.sh not in the clone;"; }
  [ -f "$SPEC/tools/eth_days_fetch.py" ] && [ -f "$SPEC/tools/tdh_derive_days.py" ] || { ok=0; why="$why spec tools not found under $SPEC/tools (--spec);"; }
  [ -d "$DATA" ] || { ok=0; why="$why spec data folder not found: $DATA (--data);"; }
  S="$(find_snapshot || true)"; [ -n "$S" ] && SNAP="$S" || { ok=0; why="$why the kept 46635 snapshot was not found (--snapshot);"; }
  if [ "$ok" = 1 ]; then pass 1 "preflight (snapshot $SNAP)"; else fail 1 "preflight:$why"; fi
else SNAP="$(find_snapshot || true)"; fi

# ---- 2 tor fetch -------------------------------------------------------------------------------------------------------------------
if want 2; then
  F1="$DATA/tdh-account-weights-all-20789.json"; F2="$DATA/tdh-wallet-leaves-20789.json"
  # V96: both day-20789 files are COMMITTED in the spec repo (spec/data, PR 180), so for 20789 the Tor fetch is normally unnecessary: update the spec clone (git pull) instead.
  # Read-only report of what the data folder holds (the executor needs the first two; the others are for the spec's own tools / notes):
  for f in tdh-account-weights-all-20789.json tdh-wallet-leaves-20789.json tdh-account-weights-20789.json tdh-identity-weights-20789.json tdh-residual-20789.json; do
    if [ -s "$DATA/$f" ]; then echo "   present: $f"; else echo "   absent:  $f"; fi
  done
  if [ -s "$F2" ] && grep -q '"matches_chain_wallet_root": *false' "$F2" 2>/dev/null; then
    echo "   note: the 20789 wallet leaves do NOT hash to the chain's wallet_root (matches_chain_wallet_root false): a root mismatch at the rating or vote scan may be the table's. tdh-residual-20789.json (one account, -1957) is applied by the executor as a derived workaround (residual_applied: derived_not_checked_against_chain; MEME_NO_RESIDUAL=1 turns it off)."
  fi
  if [ -s "$F1" ] && [ -s "$F2" ]; then
    skip 2 "both day-20789 files already exist ($F1, $F2): no Tor fetch needed for 20789"
  else
    echo "-- the two files above are committed in the spec repo's data/ since V96: try 'git -C $SPEC pull --ff-only' first; the Tor fetch below is only the fallback."
    GO=0
    if [ "$APPLY" = 1 ] && [ "$FETCH_TOR" = 1 ] && [ "${TOR_FETCH_APPROVED_BY_EDUARDO:-}" = yes ]; then GO=1; fi
    echo "-- step 2 needs Eduardo's typed approval: --apply --fetch-tor AND TOR_FETCH_APPROVED_BY_EDUARDO=yes. Own Tor only: socks5h://$TOR_SOCKS (the Meme Watcher's, not the official validator's)."
    # a tiny launcher routes the spec tool's urllib through the watcher's own SOCKS port (needs PySocks); the tool itself is not modified
    LAUNCH='import runpy,socket,sys; import socks; socks.set_default_proxy(socks.SOCKS5,"127.0.0.1",9251,rdns=True); socket.socket=socks.socksocket; sys.argv=sys.argv[1:]; runpy.run_path(sys.argv[0],run_name="__main__")'
    T="$SPEC/tools"
    if [ "$GO" = 1 ]; then
      python3 -c 'import socks' 2>/dev/null || { fail 2 "PySocks is not installed (python3 -m pip install PySocks): not improvising another route"; }
      if command -v nc >/dev/null 2>&1; then nc -z 127.0.0.1 9251 2>/dev/null || fail 2 "the Meme Watcher's own Tor is not listening on $TOR_SOCKS (start the watcher; this script never starts or uses another Tor)"; fi
    fi
    if [ "$GO" = 1 ]; then
      (cd "$SPEC" && run python3 -I -c "$LAUNCH" "$T/eth_days_fetch.py" plan) || fail 2 "eth_days_fetch.py plan"
      (cd "$SPEC" && run python3 -I -c "$LAUNCH" "$T/eth_days_fetch.py" fetch 20789 20789) || fail 2 "eth_days_fetch.py fetch 20789 20789"
      D="$(cd "$SPEC" && python3 -I "$T/tdh_derive_days.py" --days 20789 20789 --write-data 2>&1)"; RC=$?
      printf '%s\n' "$D"
      say python3 -I "$T/tdh_derive_days.py" --days 20789 20789 --write-data
      if [ "$RC" != 0 ] || printf '%s' "$D" | grep -qw FAIL; then
        echo "STEP 2: FAIL  the derivation reported FAIL or an error (like day 20788). STOPPED: any hand-written file must be flagged derived_not_checked_against_chain and decided by a person; nothing was improvised."
        exit 1
      fi
      { [ -s "$F1" ] && [ -s "$F2" ]; } || fail 2 "the derivation did not write both files ($F1, $F2)"
      pass 2 "day-20789 files written"
    else
      say python3 -I -c "<socks launcher: PySocks via $TOR_SOCKS>" "$T/eth_days_fetch.py" plan
      say python3 -I -c "<socks launcher: PySocks via $TOR_SOCKS>" "$T/eth_days_fetch.py" fetch 20789 20789
      say python3 -I "$T/tdh_derive_days.py" --days 20789 20789 --write-data
      dry 2 "commands printed only (gate: --apply --fetch-tor and TOR_FETCH_APPROVED_BY_EDUARDO=yes)"
    fi
  fi
fi

# ---- 3 forward replay --------------------------------------------------------------------------------------------------------------
if want 3; then
  [ -n "$OUT" ] || OUT="${TMPDIR:-/tmp}/forward-replay.$$"
  if run "$REPO/scripts/forward_replay.sh" --data "$DATA" --snapshot "${SNAP:-<46635 snapshot>}" --to "$TO" --out "$OUT"; then
    if [ "$APPLY" = 1 ]; then pass 3 "replay to $TO (summary: $OUT/summary.json, copied to $WATCHER/dashboard-data/)"; else dry 3 "forward replay to $TO"; fi
  else
    RC=$?; echo "(forward_replay.sh exit $RC: 3 = a day-20789 file is missing, otherwise the run stopped at a named reason: see $OUT/summary.json)"; fail 3 "forward replay exit $RC"
  fi
fi

# ---- 4 pull, rebuild, restart the dashboard --------------------------------------------------------------------------------------------
if want 4; then
  BIN="$REPO/target/release/meme-node"; PIDF="$WATCHER/dashboard.pid"
  if [ "$APPLY" = 1 ]; then
    run git -C "$REPO" pull --ff-only origin main || fail 4 "git pull --ff-only"
    (cd "$REPO" && run cargo build --release --bin meme-node) || fail 4 "cargo build"
    # stop only the dashboard THIS script started: its pid file, and only if that pid is our own binary running `dashboard`
    if [ -f "$PIDF" ]; then
      PID="$(cat "$PIDF")"; CMD="$(ps -p "$PID" -o command= 2>/dev/null || true)"
      case "$CMD" in "$BIN dashboard"*) say kill "$PID"; kill "$PID" 2>/dev/null || true; sleep 1 ;; *) echo "(pid file $PIDF does not name our dashboard: left alone)" ;; esac
    fi
    mkdir -p "$WATCHER" || fail 4 "cannot create $WATCHER"
    say "cd $REPO && nohup $BIN dashboard --canonical $CANON --port $PORT > $WATCHER/dashboard.log 2>&1 &"
    (cd "$REPO" && nohup "$BIN" dashboard --canonical "$CANON" --port "$PORT" > "$WATCHER/dashboard.log" 2>&1 & echo $! > "$PIDF")
    sleep 2
    if command -v curl >/dev/null 2>&1 && curl -fs "http://127.0.0.1:$PORT/api/version" >/dev/null 2>&1; then pass 4 "dashboard at http://127.0.0.1:$PORT/ (pid $(cat "$PIDF"))"; else fail 4 "dashboard did not answer on 127.0.0.1:$PORT (see $WATCHER/dashboard.log)"; fi
  else
    say git -C "$REPO" pull --ff-only origin main
    say "cd $REPO && cargo build --release --bin meme-node"
    say "kill <pid in $PIDF, only if it is $BIN dashboard>"
    say "cd $REPO && nohup $BIN dashboard --canonical $CANON --port $PORT > $WATCHER/dashboard.log 2>&1 &"
    dry 4 "pull, rebuild, restart dashboard on http://127.0.0.1:$PORT/ (needs --apply)"
  fi
fi

# ---- 5 package the Mac 0.2.0 archive (no Developer ID signing, no notarization, no publish) --------------------------------------------
if want 5; then
  if [ "$APPLY" = 1 ]; then
    (cd "$REPO" && run scripts/package_mac_app.sh) || fail 5 "package_mac_app.sh"
    pass 5 "built $REPO/dist (not signed with a Developer ID, not published, no tag)"
  else
    say "cd $REPO && scripts/package_mac_app.sh"
    dry 5 "build the Mac archive (needs --apply); nothing is published or tagged"
  fi
fi
# ---- 6 live follower check (read-only: reads one file the follower wrote and does two public GETs on localhost) ---------------------------------------
if want 6; then
  LS="$WATCHER/live-status.json"; guard_path "$LS"
  say python3 -I -c "<read $LS: state, plain, updated_at>"
  R="$(python3 -I - "$LS" <<'PY'
import json, sys, time, datetime
try:
    d = json.load(open(sys.argv[1]))
except FileNotFoundError:
    print("SKIP|The follower has not written live-status.json yet (is Meme Watcher running?)"); sys.exit()
except Exception:
    print("FAIL|live-status.json cannot be read"); sys.exit()
plain = str(d.get("plain") or "").replace("\n", " ")[:300]
u = d.get("updated_at")
try:
    if isinstance(u, (int, float)):
        ts = u / 1000 if u > 1e11 else u
    else:
        ts = datetime.datetime.fromisoformat(str(u).replace("Z", "+00:00")).timestamp()
except Exception:
    print("FAIL|live-status.json has no readable updated_at. " + plain); sys.exit()
age = time.time() - ts
if age >= 120:
    print("FAIL|The status is stale: last update %d min ago. %s" % (age // 60, plain)); sys.exit()
if d.get("state") not in ("following", "behind"):
    print("FAIL|The follower is not following (state %s). %s" % (d.get("state"), plain)); sys.exit()
print("PASS|" + (plain or "following"))
PY
)"
  KIND="${R%%|*}"; MSG="${R#*|}"
  echo "   live-status: $KIND  $MSG"
  PAGES=1
  for U in "http://127.0.0.1:6540/" "http://127.0.0.1:$PORT/api/report"; do
    say curl -fsS --max-time 5 -o /dev/null "$U"
    if command -v curl >/dev/null 2>&1 && curl -fsS --max-time 5 -o /dev/null "$U" 2>/dev/null; then echo "   page $U: PASS  answers"; else echo "   page $U: FAIL  does not answer"; PAGES=0; fi
  done
  if [ "$KIND" = PASS ] && [ "$PAGES" = 1 ]; then pass 6 "$MSG"
  elif [ "$KIND" = SKIP ]; then skip 6 "$MSG"
  elif [ "$KIND" = PASS ]; then fail 6 "the follower looks fine ($MSG) but a page does not answer"
  else fail 6 "$MSG"; fi
fi
echo "== done ($(mode))"
exit 0
