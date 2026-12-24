#!/bin/sh
# Runs the official executor from a snapshot of OUR state (docs/OFFICIAL-ANSWER-KEY.md, update 0.3.35). $1 = snapshot file, $2 = last height, rest = extra harness flags.
#   sh tools/official-harness/run-from.sh s46362.snap.gz 47659 --quiet --dump-h 46377 --dump-dir /tmp/ak
# Inputs come from the environment (no path of a private file is written here): SPEC_MAIN (spec repo main clone, for canonical-chain.txt), REPLAY_DATA (bodies, own TDH lists, roster lists),
# GENESIS_DIR (the two private import files, never committed), MEME (this clone), HARNESS (the built binary).
set -e
MEME=${MEME:-$(cd "$(dirname "$0")/../.." && pwd)}
SPEC_MAIN=${SPEC_MAIN:-/mnt/project-files/scratch/src/spec-main}
REPLAY_DATA=${REPLAY_DATA:-/mnt/project-files/scratch/replay-data}
GENESIS_DIR=${GENESIS_DIR:-/mnt/project-files/private/genesis}
SNAP=$1; TO=$2; shift 2
M=$MEME/testdata; S=$REPLAY_DATA
R=""; for d in 20784 20786 20787 20788; do R="$R,$S/roster-current-$d.json"; done
T=""; for d in 20787 20788 20789 20790 20791; do T="$T,$S/tdh-wallet-leaves-own-$d.json"; done
# EXTRA_TDH_DAYS="20792 ...": days whose list (tdh-wallet-leaves-<day>.json) was rebuilt from the chain's own membership and hashes to the on-chain item's wallet_root (docs/CLOUD-REPLAY.md).
for d in ${EXTRA_TDH_DAYS:-}; do T="$T,$S/tdh-wallet-leaves-$d.json"; done
# ROSTER_RESUME=<exec-resume.json of our own state at the snapshot's height> ROSTER_RESUME_DAYS=20791: a roster list the Mac export does not hold is rebuilt from our executor's keys / weights / activity and the
# state's 0c13 records, and held only if the official `roster::verify_list` accepts it against the state's Roster record (the day-20791 list: 54,963 on).
RR=""; [ -n "${ROSTER_RESUME:-}" ] && RR="--roster-resume $ROSTER_RESUME --roster-resume-days ${ROSTER_RESUME_DAYS:-20791}"
exec ${HARNESS:-/tmp/claude-0/official-target/release/official-harness} \
  --snapshot "$SNAP" --bodies $S/bodies-all --schedule $M/state-full/schedule-v1-v19.bin --canonical $SPEC_MAIN/spec/data/canonical-chain.txt \
  --genesis $M/genesis --roster-json "${R#,}" --tdh-real "${T#,}" --tdh-dummy \
  --identities $GENESIS_DIR/identities --waves $GENESIS_DIR/waves --to $TO $RR "$@"
