#!/usr/bin/env bash
# One-shot Mac sweep for docs/EXECUTOR.md 14zg (block 56,401, the first `vote::approve` on chain). Read-only: runs `meme-node execute` (our own executor, never the official validator), prints numbers only.
#
#   RU_CMD="<meme-node execute command that replays 55,058..57,775 from the 55,057 seed, as for run 47>"  scripts/sweep_run48.sh > sweep_run48.txt 2>&1
#
# One replay per EXEC_APPROVE_* setting (fresh --state-dir each: put the literal @STATE@ where the command takes the state dir). For each: the first three `diverged at` lines (the FIRST one is the
# verdict: a setting that reproduces the header root of 56,401 moves it past 56,401 and 56,403, ideally to 57,137 where the 0x131 family starts) and the `[approve-trace]` lines (numbers only: kind, threshold,
# entry total, max winners, next occurrence, due, entry count, decision status, endedHeight). SETTINGS can be overridden (a `;`-separated list of env assignments, `-` = the default).
set -u
: "${RU_CMD:?set RU_CMD}"
fresh() { local d; d=$(mktemp -d /tmp/sweep_state.XXXXXX); printf '%s' "${1//@STATE@/$d}"; }
SETTINGS=${SETTINGS:-"-;EXEC_APPROVE_0605=keep;EXEC_APPROVE_OFF=1;EXEC_APPROVE_SETTLED=now;EXEC_APPROVE_KEY=now;EXEC_APPROVE_WORDS=zero;EXEC_APPROVE_ENDED=keep;EXEC_APPROVE_OCC=new"}
IFS=';' read -r -a LIST <<< "$SETTINGS"
for s in "${LIST[@]}"; do
  echo "=== approve setting: $s"
  if [ "$s" = "-" ]; then envs=(); else envs=("$s"); fi
  env EXEC_CONTINUE=1 EXEC_RU_AUTO=1 EXEC_VOTE_TRACE=1 ${envs[@]+"${envs[@]}"} $(fresh "$RU_CMD") 2>&1 | grep -E 'approve-trace|FIRST DIVERGENCE|diverged' > /tmp/sweep_run48.txt
  grep 'approve-trace' /tmp/sweep_run48.txt | head -4
  grep -E 'FIRST DIVERGENCE|diverged' /tmp/sweep_run48.txt | head -3
  echo "diverged blocks: $(grep -c diverged /tmp/sweep_run48.txt)"
done
