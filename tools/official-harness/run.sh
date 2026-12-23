#!/bin/sh
# Runs the official executor on the pinned seed 37414 (see docs/OFFICIAL-ANSWER-KEY.md). $1 = last height, rest = extra harness flags.
set -e
SRC=${SRC:-/mnt/project-files/scratch/src}      # clones of meme-node (MEME) and the spec data branch (SPEC)
MEME=${MEME:-$SRC/meme-node}; SPEC=${SPEC:-$SRC/spec-data}
M=$MEME/testdata; S=$SPEC/spec/data
TO=${1:-40709}; [ $# -gt 0 ] && shift
exec ${HARNESS:-/tmp/claude-0/official-target/release/official-harness} \
  --snapshot $M/state-full/state-snapshot-37414.snap.gz --bodies $S/bodies-all \
  --schedule $M/state-full/schedule-v1-v19.bin --canonical $S/canonical-chain.txt \
  --genesis ${GENESIS:-$M/genesis} --roster-json $M/consensus/roster-current-20784.json \
  --tdh-weights $M/archive/tdh-account-weights-20764-20784.json,$M/consensus/tdh-account-weights-20785.json,$M/consensus/tdh-account-weights-all-20786.json,$S/tdh-account-weights-20788.json,$S/tdh-account-weights-20791.json \
  --tdh-real $S/tdh-wallet-leaves-own-20787.json,$S/tdh-wallet-leaves-own-20788.json,$S/tdh-wallet-leaves-own-20789.json,$S/tdh-wallet-leaves-own-20790.json,$S/tdh-wallet-leaves-own-20791.json \
  --tdh-dummy --to $TO "$@"
