#!/usr/bin/env bash
# One-shot Mac sweep for docs/EXECUTOR.md 14zc. Read-only: runs `meme-node execute` (our own executor, never the official validator) and prints numbers only.
#
#   RU_CMD="<meme-node execute command that replays 55,058..57,775 from the 55,057 seed, as for the 55,058 run>"  \
#   ADOPT_CMD="<the 53,358..55,057 replay command of run 44 (with EXEC_DIFF_FINAL)>" ADOPT_SNAP=<55057 snapshot>  \
#   scripts/sweep_run44.sh > sweep_run44.txt 2>&1
#
# Part A (RU table): one replay per EXEC_VOTE_EXTRA_MODE (0 none, 1 credit meters, 2 any vote, 3 first vote, 4 grows) with EXEC_CONTINUE=1 EXEC_RU_AUTO=1 EXEC_VOTE_TRACE=1.
#   Prints every `EXEC_RU_AUTO` delta joined with the tx kind of testdata/ru-table-54900-57973.tsv and every `[vote-trace]` line (credit source, scope, old / new vote, wallets, spent).
# Part B (adopt): EXEC_ADOPT_AT=54114 with EXEC_ADOPT_SKIP variants (default = fee-market rows skipped; "-" = none skipped = run 44) and EXEC_ADOPT_FAMILIES variants.
# Every replay gets its own scratch --state-dir: put the literal @STATE@ where the command takes the state dir (RU_CMD / ADOPT_CMD); it is replaced by a fresh mktemp -d
# directory per run (run 45: a reused directory made modes 1-4 come out empty). Part C (fee audit for 54,114): EXEC_FEE_TRACE over ADOPT_CMD without adoption.
set -u
: "${RU_CMD:?set RU_CMD}"
fresh() { local d; d=$(mktemp -d /tmp/sweep_state.XXXXXX); printf '%s' "${1//@STATE@/$d}"; }
HERE=$(cd "$(dirname "$0")/.." && pwd)
TABLE="$HERE/testdata/ru-table-54900-57973.tsv"
MODES=${MODES:-"0 1 2 3 4"}
for m in $MODES; do
  echo "=== A: EXEC_VOTE_EXTRA_MODE=$m"
  env EXEC_CONTINUE=1 EXEC_RU_AUTO=1 EXEC_VOTE_TRACE=1 EXEC_VOTE_EXTRA_MODE="$m" $(fresh "$RU_CMD") 2>&1 | grep -E 'EXEC_RU_AUTO|\[vote-trace\]|FIRST DIVERGENCE|diverged' > "/tmp/sweep_run44_A$m.txt"
  # per kind: number of blocks with a delta, and the delta values
  grep EXEC_RU_AUTO "/tmp/sweep_run44_A$m.txt" | sed -E 's/.*block ([0-9]+) RU model ([0-9]+) header ([0-9]+) \(delta ([+-]?[0-9]+)\).*/\1 \2 \3 \4/' | while read -r h a b d; do
    kind=$(awk -F'\t' -v h="$h" '$1==h {print $6; exit}' "$TABLE" | tr ' ' '\n' | cut -d: -f1 | sort -u | tr '\n' ',')
    echo "A$m block $h kind ${kind:-?} model $a header $b delta $d"
  done
  grep -c EXEC_RU_AUTO "/tmp/sweep_run44_A$m.txt" | sed "s/^/A$m RU deltas: /"
  grep '\[vote-trace\]' "/tmp/sweep_run44_A$m.txt"
  grep -E 'FIRST DIVERGENCE|diverged' "/tmp/sweep_run44_A$m.txt" | head -3
done
if [ -n "${ADOPT_CMD:-}" ] && [ -n "${ADOPT_SNAP:-}" ]; then
  for skip in "" "-" "0001,0901,0a06,0a07,0c10,0c11,0c1a,0c18,0c19"; do
    for fam in "" "0101,0102,0103,010a,0117,011c,0118"; do
      echo "=== B: ADOPT_SKIP='${skip:-default}' ADOPT_FAMILIES='${fam:-none}'"
      envs=(EXEC_CONTINUE=1 EXEC_RU_AUTO=1 EXEC_ADOPT_AT=54114 EXEC_ADOPT_SNAP="$ADOPT_SNAP" EXEC_ADOPT_FAMILIES="$fam")
      [ -n "$skip" ] && envs+=(EXEC_ADOPT_SKIP="$skip")
      env "${envs[@]}" $(fresh "$ADOPT_CMD") 2>&1 | grep -E 'adopt-at|FIRST DIVERGENCE|diverged at|state_root matched|EXEC_RU_AUTO' | cut -c1-300 | head -40
    done
  done
fi
if [ -n "${ADOPT_CMD:-}" ]; then
  echo "=== C: fee trace, no adoption (53,358 -> 55,057)"
  env EXEC_CONTINUE=1 EXEC_RU_AUTO=1 EXEC_FEE_TRACE=1 $(fresh "$ADOPT_CMD") 2>&1 | grep -E 'fee-trace|FIRST DIVERGENCE|diverged at' > /tmp/sweep_run44_C.txt
  awk 'NR<=40' /tmp/sweep_run44_C.txt; echo '...'; tail -5 /tmp/sweep_run44_C.txt
  echo "C invariant_gap != 0 lines: $(grep -c 'invariant_gap=[-1-9]' /tmp/sweep_run44_C.txt)"
fi
echo "done"
