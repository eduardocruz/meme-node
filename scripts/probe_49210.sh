#!/bin/sh
# Block 49,210 (docs/EXECUTOR.md 14zq): one replay that stops at 49,210 and evaluates single-row hypotheses against the header root. Read-only, numbers and key families only.
# usage: scripts/probe_49210.sh <spec/data dir> <47,659 kept snapshot> <49,502 kept snapshot> <NEW state dir>
set -e
D=$1; S47=$2; S49=$3; ST=$4
: > "$ST.empty.jsonl"
EXEC_CONTINUE=1 EXEC_TRY="$ST.empty.jsonl" EXEC_TRY_H=49210 EXEC_TRY_SCAN=1 EXEC_TRY_PAIRS=1 EXEC_TRY_ADOPT="$S49" \
  meme-node execute --data "$D" --snapshot "$S47" --state-dir "$ST" --from 47659 --to 49210 2>&1 | grep -E '^TRY|try-scan|try-adopt|try-pairs|ROOT MISMATCH at block 49210'
