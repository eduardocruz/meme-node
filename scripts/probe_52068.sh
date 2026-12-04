#!/usr/bin/env bash
# Diagnostic sweep for block 52,068 (docs/EXECUTOR.md 14n). Read-only: runs `meme-node execute` (our own executor, never the official validator) once per
# knob tuple and prints only the tuples whose derived state root equals the header root (the EXEC_TRY noop variant prints `TRY noop MATCH`), plus a compact table.
#
#   EXEC_CMD="<the exact `meme-node execute ...` command line you use for the replay>" scripts/probe_52068.sh
#
# Knob lists (space separated; defaults below). Each tuple is one full replay run, so narrow the lists for a first pass:
#   PACES="0 1 2 ... 120"   EXEC_SCAN_PACE (forced roster-scan pace at 52,068; "-" = not forced)
#   SLIPS="- 0 1"           EXEC_APPLY_SLIP ("-" = default)
#   WALKS="- 1"             EXEC_WALK_DONE  (1 = the walk's work is not in the scan budget)
#   ROLLD="0"               EXEC_ROLL_SPENT_DELTA   BINDD="0"  EXEC_BIND_SPENT_DELTA
# Example first pass:  PACES="- $(seq -s' ' 0 120)" SLIPS="-" WALKS="-"
set -u
H=${H:-52068}
: "${EXEC_CMD:?set EXEC_CMD to the replay command line}"
PACES=${PACES:-"- $(seq -s' ' 0 120)"}
SLIPS=${SLIPS:-"- 0 1"}
WALKS=${WALKS:-"- 1"}
ROLLD=${ROLLD:-"0"}
BINDD=${BINDD:-"0"}
TRY=$(mktemp /tmp/probe52068.XXXXXX.jsonl)
echo '{"name":"noop","ops":[]}' > "$TRY"
trap 'rm -f "$TRY"' EXIT
printf '%-5s %-5s %-5s %-7s %-7s %s\n' pace slip walk rolld bindd result
hits=0
for n in $PACES; do for sl in $SLIPS; do for w in $WALKS; do for rd in $ROLLD; do for bd in $BINDD; do
  env_args=(EXEC_TRY="$TRY" EXEC_TRY_H="$H" EXEC_SCAN_PACE_H="$H" EXEC_ROLL_SPENT_DELTA="$rd" EXEC_BIND_SPENT_DELTA="$bd")
  [ "$n" != "-" ] && env_args+=(EXEC_SCAN_PACE="$n")
  [ "$sl" != "-" ] && env_args+=(EXEC_APPLY_SLIP="$sl")
  [ "$w" != "-" ] && env_args+=(EXEC_WALK_DONE="$w")
  out=$(env "${env_args[@]}" $EXEC_CMD 2>&1)
  res=$(printf '%s\n' "$out" | grep -m1 '^TRY noop' || printf '%s\n' "$out" | tail -1 | cut -c1-80)
  printf '%-5s %-5s %-5s %-7s %-7s %s\n' "$n" "$sl" "$w" "$rd" "$bd" "$res"
  case "$res" in *MATCH*) hits=$((hits+1)); echo "MATCHING TUPLE: pace=$n apply_slip=$sl walk_done=$w roll_delta=$rd bind_delta=$bd (header root of block $H)";; esac
done; done; done; done; done
echo "done: $hits matching tuple(s)"
