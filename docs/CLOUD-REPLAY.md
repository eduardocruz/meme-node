# Cloud replay (no Mac round trip)

The ledger replay (`meme-node execute`) runs in a cloud container from the pinned seed (state snapshot 37,414) with the same inputs the Mac uses, so fixes
can be tested here, several at a time. `scripts/cloud_replay.sh` wraps the steps. Measured on 4 cores: **37,414 to 47,659 in 185 s** (peak RSS about 250 MB),
37,414 to 38,000 in 8 s, a resume from a snapshot at 47,659 to 55,000 in 389 s.

## What is private, and where it lives

| What | Where (relative to the project storage) | Rule |
|---|---|---|
| "Identities v1" file (7,217,447 bytes) and "Waves v1" file (595,476 bytes) | `private/genesis/identities`, `private/genesis/waves` | Never in GitHub or any repo. Never print rows, wallets or handles. The `*-check` commands print counts and hashes only. |
| State dirs and snapshots (hold identity rows) | `scratch/state-*`, `scratch/snaps/` | Local only, never committed. |
| Public chain data copy (`REPLAY_DATA`) | `scratch/replay-data` | Public data, but 500 MB: not committed here. |

`GENESIS_DIR` and `WORK` come from the environment (script header). The network mount used here does not support `chmod` (files show as 644) or
symlinks and is `noexec` (run the script with `bash scripts/cloud_replay.sh`, not directly): keep the files in the private folder and out of every repo.

## Setup (once)

```
export CARGO_TARGET_DIR=/tmp/claude-0/target-shared WORK=/mnt/project-files/scratch
cargo build --release                       # in a meme-node clone (main)
bash scripts/cloud_replay.sh data           # clones the private spec repo (main + branch data/chain-exports, LFS skipped) and copies spec/data side by side
bash scripts/cloud_replay.sh genesis        # git lfs pull validator-0.29.0/validator (215 MB, never run), extract both files, delete the binary
```

`genesis` runs `meme-node identities-check --extract-from <binary> --out <file>` and `meme-node waves-check --extract-from ...`. Both files are in the
0.29.0 binary (identities at offset 74,152,865; waves at 81,370,317, two copies each); their keccak256 equal the schedule's hashes
(`9ec9a51b...3f0a5`, `b25f07ff...cd1c9`) and the identities import units equal the chain's count (194,353).

`REPLAY_DATA` = spec `main` `spec/data` with the `data/chain-exports` branch copied over it (the branch holds only the files an export adds; its body chunks are
supersets and `data::body_chunk_files` keeps the highest range). It holds bodies and headers to **55,539** (and a Watcher export 57,776..110,586 with nothing
between 55,540 and 57,775), the 37,414 seed (`state-full/state-snapshot-37414.snap.gz`), TDH tables (`tdh-account-weights-all-*`, `tdh-wallet-leaves-own-*`), rosters,
cycles and the census files. The kept 47,659 / 49,502 snapshots are NOT in the spec repo, only their family summaries.

## Run

```
bash scripts/cloud_replay.sh run 37414 47659 a            # state dir $WORK/state-a, logs $WORK/logs/a.{log,err}, report a.report.json
SNAPSHOT=$WORK/snaps/<file> bash scripts/cloud_replay.sh run 47659 54963 b   # continue from a snapshot at 47659
EXTRA_ENV="EXEC_DUMP_RANGE=46360-46366" bash scripts/cloud_replay.sh run 37414 47659 dump
```

The script is the long form of:

```
MEME_IDENTITIES_FILE=<genesis>/identities MEME_WAVES_FILE=<genesis>/waves MEME_SPEC_DATA=<replay-data> EXEC_CONTINUE=1 EXEC_FACTS=1 EXEC_TDH_DUMP=1 \
  meme-node execute --data <replay-data> --from 37414 --to 47659 --state-dir <state> --save-resume
```

Run several at once with different `LABEL`s (each has its own state dir and logs; each needs about 250 MB of RAM and 120 MB of disk).

### Saving a state and continuing from it

`execute` keeps its state in `--state-dir` (an LSM store). `--save-resume` writes `exec-resume.json` and checkpoints it only when the run ends consistent (every block
matched or it stopped before a block it cannot execute). A mismatching run leaves a state that is wrong, so never seed from it for a real test.
To continue from a state, turn it into a `6529STATE1` snapshot and pass it with `--snapshot`:

```
bash scripts/cloud_replay.sh snap $WORK/state-a 47659 $WORK/snaps/47659.snap.gz     # examples/state_to_snapshot.rs (read-only helper, no executor change)
SNAPSHOT=$WORK/snaps/47659.snap.gz bash scripts/cloud_replay.sh run 47659 54963 b
```

Work on a copy of the state dir if it must stay byte-identical (the store replays its WAL on open). A snapshot at a later day also needs the day rosters
(`EXEC_ROSTERS_FROM=<exec-resume.json>`, see `EXEC_ROSTERS_FROM` in docs/EXECUTOR.md, or `meme-node seed-kept`).

## Results (main 0.3.34, 2026-12-23)

* **37,414 to 47,659** (185 s): `executed 10245, state_root matched 8948/10245; write sets equal to the real commit 2452/10245`. Same as the Mac (0.3.31 / 0.3.32 / 0.3.34).
  **First divergence at 46,363** (TdhDailyApply of day 20788): predicted `b29a48b0...6c3d87`, header `883dd4c8...026c83`. Predicted writes by family at 46,363:
  `0001 p1, 0911 p1, 0912 p1, 0922 p1, 0923 p52, 0924 p52, 0a05 p2, 0a06 p13, 0a07 p1, 0c10 p1, 0c11 p1, 0d03 p1/d1, 0d05 p2, 0d06 p2, 0d07 p52, 0d08 p1, 0d09 p1/d1, 0d0a p1, 0d0b p52`.
  With the validator's own day-20788 list the TDH dump now reads `wallet_root`, `wallet_count` (11,195), `identity_count` (10,247) and `total_tdh` EQUAL to the item of the real body;
  `token_root`, `changes_root`, `pairs_root`, `actors_root`, `tdh_rule_id` and the cutoff fields are "not computable here (token list is not served)", so the difference at 46,363 is in
  a part of the item or a row the tables do not cover. The words line: `tdh 59fa5d36...` is the executor's tdh word. All 1,297 blocks 46,363..=47,659 differ afterwards (the error carries on).
* **47,659 to 55,000 from the (wrong) state above** (389 s, 7,305 blocks): 0 matched, as expected; the first hard stop is block **54,965**:
  `unsupported: day roll [merge-rest]: a merge ends with 800000000000000 left in its reserve to pay back to the payer (credit_unbound not modelled)`. The merge tx of 54,963 itself executes.
  This is indicative only: it says nothing about the real state at 54,963 (a replay from the Mac's real 47,659 snapshot is needed for that).
* Because roots are wrong from 46,363, no valid state at 47,659, 54,962 or 57,812 can be produced here. Heights past 55,539 also lack bodies between 55,540 and 57,775 in the data. The tainted
  47,659 snapshot (26 MB) and its state dir are kept only to show the mechanics (`snaps/tainted-47659-diverged-at-46363.snap.gz`, `state-a`).

Next step to get valid states: fix 46,363 (replay the 8,948-block prefix in 185 s per try), then the saved states and snapshots at 47,659 / 54,962 follow with the commands above.

## Results (0.3.35, 2026-12-23): the pinned-seed replay is valid to 54,962

* **37,414 to 47,659** (about 180 s): `executed 10245, state_root matched 10245/10245; write sets equal to the real commit 2452/10245`. The five fixes that got 46,363..47,659 right are in docs/EXECUTOR.md 15y; they were found
  with the official answer key (docs/OFFICIAL-ANSWER-KEY.md), whose executor, run from our state at 46,362, matches all 1,297 headers of 46,363..=47,659 with no substitute list.
* **47,659 to 54,962** from the snapshot of the valid 47,659 state (325 s, `EXEC_ROSTERS_FROM` = its `exec-resume.json`): `executed 7303, state_root matched 7303/7303`. 54,963 (the merge) matches too.
* **54,963 on**: 54,964 root mismatch and 54,965 `day roll [merge-rest] ... credit_unbound not modelled`, left as they were (EXECUTOR.md 15y has the predicted families).
* Valid states kept (private, never committed): `scratch/state-valid-47659`, `scratch/snaps/valid-47659.snap.gz`, `scratch/state-valid-54962`, `scratch/snaps/valid-54962.snap.gz`.

## Results (0.3.37, 2026-12-23): the pinned-seed replay is valid to 55,539 (the end of the bodies before the data gap)

* **37,414 to 55,539** continuous (524 s, peak RSS 241 MB): `executed 18125, state_root matched 18125/18125; write sets equal to the real commit 2452/18125`. 54,963 (the first 0x113 IDENTITY_MERGE), 54,964 (the off-roster walk's call, 9 slots after
  its finish: it waits for room), 54,965 (the merge ends and pays 800,000,000,000,000 back to its payer) and every block to 55,539 match. The two fixes are docs/EXECUTOR.md 16a.
* From the valid 54,962 snapshot: `executed 577, state_root matched 577/577` (22 s). The official harness from the same snapshot (`ROSTER_RESUME=state-valid-54962/exec-resume.json sh tools/official-harness/run-from.sh <snap> 55539`)
  also matches 577/577 (docs/OFFICIAL-ANSWER-KEY.md, 0.3.37).
* Valid states kept (private, never committed): `scratch/state-f` (55,539) and `scratch/snaps/valid-55539.snap.gz`, besides the 47,659 and 54,962 ones.
* **Where it stops:** 55,540..57,775 has no bodies in `replay-data` (the Mac export of that gap is not in the spec repo's `data/chain-exports` branch yet; main and the branch are at the same commits as before). `execute` cannot run past 55,539
  until it does; re-sync with `bash scripts/cloud_replay.sh data` and resume from `snaps/valid-55539.snap.gz` (`SNAPSHOT=... EXEC_ROSTERS_FROM=state-f/exec-resume.json bash scripts/cloud_replay.sh run 55539 <to> g`).

## Results (block-end 16b, 2026-12-23): vote-job steps, merge units 7 / 8 and stages 2 / 3 against the official source

* **37,414 to 55,539** continuous (490 s, peak RSS 239 MB): `executed 18125, state_root matched 18125/18125`. From the valid 54,962 snapshot (`EXEC_ROSTERS_FROM` = its `exec-resume.json`): `executed 577, state_root matched 577/577` (26 s). No block of the data runs the new
  paths (no merge past 54,965, no vote job past its opening), so the check says the changes did not disturb the proven range; the new code is covered by unit tests (docs/EXECUTOR.md 16b).
* The data still stops at 55,539; the replay of 55,540 onward (rule 10 to 11 and later) waits for the Mac export of 55,540..57,775 and for `execute` to pass rule 11 (docs/EXECUTOR.md 16b (a)).
## Results (0.3.38, 2026-12-23): rules 12..19 wired; the data still ends at 55,539

From the valid 54,962 snapshot (`SNAPSHOT=$WORK/snaps/valid-54962.snap.gz EXTRA_ENV=EXEC_ROSTERS_FROM=<state-valid-54962>/exec-resume.json bash scripts/cloud_replay.sh run 54962 55539 <label>`): `executed 577, state_root matched 577/577` (25 s), as in 0.3.37.
`run 55539 57800` stops before executing anything: `canonical blocks 1..=55539 not all found in the body chunks` (55,540..57,775 are not in the replay data; the Watcher export 66,797..110,586 has no state to start from). Nothing past 55,539 can be shown as verified until the Mac exports the gap.

## Results (2026-12-24): the replay is valid to 58,581; TDH days after the identity switch

Data re-synced (`bash scripts/cloud_replay.sh data`): bodies and headers now cover 55,540..113,346 (the Watcher export 57,776..66,796 and 66,797..110,586, the gaps 60,141..63,379 and the tip 110,587..113,346). Resume from the valid 55,539 snapshot
(`SNAPSHOT=snaps/valid-55539.snap.gz EXEC_ROSTERS_FROM=state-f/exec-resume.json bash scripts/cloud_replay.sh run 55539 57812 g`): `executed 2273, state_root matched 2273/2273` (55 s; rules 10 and 11, the day roll of 20792 is the next block).

* **Day 20792 needs a TDH list the cloud did not have; the cloud derives it.** The day roll at 57,813 applies the TdhDailyApply item of day 20792 (`FIRST DIVERGENCE ... no TDH weights table for applied day 20792`). All its inputs are public:
  `tools/eth_days_fetch.py fetch 20792 20792` (read-only archive RPC, `ETH_RPC` default `https://rpc.mevblocker.io`; about 12 minutes, most of it the 582 `getClaimForToken` calls and the proofs) writes `eth-*-20792-20792.*`; the TDH of the day is then
  `tdh_derive_days.py ... --days 20792 20792 --write-data`.
* **The Ethereum consolidation events are not the grouping after the identity switch.** From day C (20787, rule id tdh-v1.5) the official TDH takes its groups from the chain: `Source::Membership` (tdh-core `consolidation.rs`, P26 6.6; chain-node `membership.rs`: the
  `AddressBinding` rows of the state the day's first block runs on, grouped by principal, no four-wallet limit). This is the cause of the "+1,957 / +4 wallets" residual of days 20787..20791 (one 4-wallet Ethereum cluster the chain does not hold). With the groups of OUR OWN state at 57,812
  (`scripts/tdh_membership_from_snapshot.py SNAP OUT.json`, then `scripts/derive_tdh_membership.py SPEC_DIR OUT.json -- OUT_DIR --days 20792 20792 --write-data`) day 20792 reproduces the on-chain item exactly: `20792 PASS (ITEM at height 57813) wallets 11200 identities 10249 tokens 130330
  total_tdh 2221144089`, `matches chain wallet_root: True` (the plain Ethereum derivation: +3 wallets, token_count -1, total +1,656). The files it writes (`tdh-wallet-leaves-20792.json`, `tdh-account-weights-all-20792.json`, ...) go into `REPLAY_DATA`; they are a function of
  the identity state, so they stay out of every repository. The spec repo's `tools/tdh_derive_days.py` needs one fix for the new body file names (`bodies-gaps-60141-63379.txt.gz` breaks its `int(name.split("-")[1])` sort key).
* **Two executor fixes** (a RU price and the settle walk's unit price): `HANDLE_CLAIM` under rule 10's identity extras counts two more reads in its opWork (block 58,570, real RU 183,950; official `chain-tx work.rs` `extras`), and a key bucket that the account still
  names and that has no unit of the day settles (22,700 + 5,700 + the payout) instead of folding (the 41,000 fold is only for a retiring key; blocks 57,826 / 57,827 differed by one settle unit). The official answer key (`tools/official-harness`, now with the parent walk for heights past the
  canonical list, the whole last record of a body file and `EXTRA_TDH_DAYS=20792` for a rebuilt day list) matches every block 57,813..=58,582, so the differences were found as one row family each.
* **Result 57,813..=58,581:** `executed 769, state_root matched 769/769` from the valid 57,812 snapshot (30 s). Valid states: `scratch/snaps/valid-57812.snap.gz`, `scratch/snaps/valid-58581.snap.gz` (private, never committed).
* **Held transfers from addresses (rule 11), block 58,582.** An address account's transfer to an address that has no Receivable and is not below `minPendingAmount` is parked as a Pending item (sender = the sender's address word, id `pending_id(sender, nextSeq)`,
  recipient count keeps `nextSeq` 0, PENDING_EXPIRE 0x0f3c queued at the expiry), metering 7,400 before the counts and 17,200 after 0x2902 (`work::held_extra` 24,600); an identity's credit lands at once and reads no binding (official `money::credit_from_address`,
  `transfer::move_funds`). The wallet-signed fast path of `tx_exec` and `exec::money` both implement it.
* **keyType 6 (passkey) signatures** (`esig::verify_webauthn_tx`, official `sig::verify_webauthn_tx`), block 58,606 (PENDING_CLAIM): the client data and authenticator data are rebuilt from the proof; the claim's RU lost 4,500 because the envelope's Receivable marker was
  charged twice (the handler overlay now sees it).
* **Rule-9 wallet policies, block 58,609:** a bare wallet's IDENTITY_CREATE with a role-2 co-signer of keyType 5 (and a keyType-6 entry 0); the first POLICY_SET's work is the official reads ((members + 1) x 3,700, plus one when the wallet is bound), and a bare wallet with
  its own policy pays the policy read, 12 RU a byte (METER trace of the official harness: 2,928 for a 244-byte record).
* **Result 58,582..=60,140:** `executed 1532, state_root matched 1532/1532` from the valid 58,608 snapshot (the same run is valid from 58,581 on). Valid states: `scratch/snaps/valid-58605.snap.gz`, `valid-58608.snap.gz`, `valid-60140.snap.gz`.
* **Next divergence: block 60,141**, `0x1004 PROVIDER_REGISTER` (the AI row, P61 1.17: `Provider` records, PROVIDER numbers; then 0x1005 PROVIDER_UPDATE and 0x1009 SERVING_GRANT with ed25519 ZIP-215 proofs at 60,169, escrow 0x14xx from 65,021 on):
  a new operation family with no handler here (official `chain-exec/src/handlers/ai.rs`, `chain-tx/src/ai_ops.rs`). Days 20793 and later also need their TDH list (fetch and derive as above) when the day roll is reached.

## Results (2026-12-24, vote job / control rule / rule-12 seat): the real replay from 60,140 matches 60,141..=61,481

From `valid-60140.snap.gz` (no teacher), `meme-node execute` now matches every header `state_root` of 60,141..=61,481 (it stopped at 60,716 before). **This verifies no day.** Causes, each found with the teacher-forced differential (docs/DIFF-60141-TIP.md) and the official source v0.31.18 (logic re-expressed, nothing copied):

* **60,716 and 60,977** (`060f last row`): a vote job step that ends on an empty budget runs `votes::leave_list` (`decisions/votes.rs` `budget_store`) and writes 0612 with one voter less; the vote scan then put its own stale copy of 0612 over it (`day_roll.rs`). The leave is applied to the scan record itself.
* **61,265, 61,509 and later joins** (RU, `0102` via 9): under the identity control rule (rule 11) `membership::join` reads p's AccountPolicy, and with none in force is a control change (`control::standing_of / decide / settle_lapsed / join_effects`): Meta and each wallet's BoundAt entry and binding are read, every signer must be senior, a senior majority applies it at once with `via` 9 MAJORITY, the wallet's PtdhHolder is read (`ptdh::mask::bound`). A join that waits as a pending change, or any signer that is not senior, is a named `Gap`.
* **PROFILE_REPLACE and every op signed by a wallet that holds its own AccountPolicy** (62,264, 62,766, 62,791): step 9 charges that record's read, 12 RU a byte, also when the wallet is bound to an identity.
* **63,557, 64,695, 67,991** (0c13 / 0c14): `auth::write` takes a grant's keys ascending by keyId (a map), and a DROPPED key named again takes the block's day as `changedDay`.
* **65,683**: a wallet's own IDENTITY_REMOVE under the control rule does not read ControlPending (only the removal of another wallet settles lapsed changes).
* **66,152** (0c17): rule 12's identity validator seat (`roster::cid_verdict`): a cid's admitted accounts are judged with the identity their wallet is bound to (policy, named ValidatorSeat, single-wallet default, fresh binding, unbound wallets of a cluster); a leaf of a cluster above 16 wallets seats none.
* **Next real stop: 61,482** (0x609 SETTLEMENT_REQUEST of a bare key, `060a` differs; G2's lane). Teacher-forced, still differing in this lane: 63,561 and 63,569 (the settle's off-roster leaver: the official keeps the own bucket's remainder of a leaving account and pushes it to the off-roster list, our settle pays it out; `0003 0004 0005 0901 0910 0912 0913 0914 0915 0916 0917 091d 091e 091f 0920`), the same family at the 186 day-roll blocks of 66,430..112,366, 66,391 (handle-fix import, 0101 / 0105 / 013c) and 68,662 (0x10f).

## Results (2026-12-24, worker H1): real replay matches 60,141..=64,976; teacher-forced list 64,977 to the tip

**This verifies no day.** Real replay (`valid-60140` -> `valid-63560` -> `valid-64976`, snapshots under `scratch/snaps`, never committed): `state_root matched 3420/3420` then `1416/1416`; regression `valid-55539` -> 60,140 still `4601/4601`. Next real stop: **64,977** (`POLICY_SET` on a principal with no 0109 record, the unsupported-ops lane). Causes fixed, each against the official source (`chain-exec/src/settle.rs`, `consensus/naming.rs`, `chain-econ/src/daily/off_roster.rs`, `import/handle_fix.rs`, `handlers/waves.rs`, `handlers/handles.rs`), re-expressed:

* **63,561** (off-roster leaver): a key is named only if NAMED and on the roster of the block's day; an account left with only its own bucket (`OwnUnit::Leave`) keeps the remainder and is pushed to the off-roster list. `predict_settle::settle_room` takes the day roster.
* **63,569**: a folded key's FeeAccrual (kind 4) and merged vest entries reach the own bucket (`moved4`, entries read from the overlay).
* **66,391**: the rule-13 handle-fix import (`src/handle_fix_import.rs`, reads the private 52-byte file named by `MEME_HANDLE_FIXES_FILE` or beside `MEME_IDENTITIES_FILE`; never committed).
* **69,331**: the off-roster call window stays open while the state's `left` and the pending test allow (several calls per finish).
* **HANDLE_CLAIM work** (75,471, 75,474, 75,497, 90,351): base 43,800 + 11,100 + 7,400 at rule 10; the claim-limits meter is charged only after checks 1 and 2 and not for a take-back.
* **WAVE_CREATE 91,034**: a zero admin group passes (`resolve_admin`); a non-zero one fails 0x1004 only if its GroupDef admits everyone.
* Loader: `chunk_range` accepts the `gaps-` chunk names and `load_chain` skips heights already folded.

Teacher-forced 60,141..=113,346 with this build: 43,660 ok, 9,487 diff, 59 unsupported. From **83,674** (`RATING_SET` while a 0709 reduction job exists, unsupported) everything after differs as a cascade, so 83,674 onward is not yet readable. Before it the remaining lane items are RU diffs of 0x606 (71,499, 71,525, 76,337, 80,448), 0x701 (73,263), 0x502 (81,503), the 0x609 and 0x10f unsupported gaps, `0910` at 69,301 and the off-roster rows at 75,370 and 80,786.

## Results (2026-12-25, 0.3.60): the real replay matches 71,499..=75,369

**This verifies no day.** From `valid-71498` (snapshot with its `.resume.json` / `.beside.json` sidecars, `EXEC_ROSTERS_FROM` and `EXEC_BESIDE_LISTS_FROM`): `executed 3871, state_root matched 3871/3871` (71,499..=75,369; kept as `valid-73262` and `valid-75369`, private). Fixed against the official source (v0.31.18, logic re-expressed):

* **71,499** (`0x606`): a decision with REP credit (source 4) reads the credit from state (`credit::credit`: the voter's `RatingTotal`, or the creditor's `Rating`), so `Room::test` refuses (`spent + amount > credit`, DECISION scope) and the walk retry (`votes::walk`) releases the vote on the dead entry before the new vote takes index 0 (RU +20,500 less what the model had). The walk reads each voted entry's 0603: the prefetch now lists them (`want_vote_set`).
* **71,549** (`0x609` with entries): `count::settle_step` (`decisions/count.rs`, `score.rs`): scoring units (196,400 each, DecisionEntryAt, Entry, the two binary searches over the 0604 rows), the rank order (score, then the last increase's time, height and ordinal descending, then entryId ascending), the closing unit (241,800; each kept entry leaves as WINNER with `resultTime` and `rank`), the Result keeps `next` = `activeEntries`.
* **73,263 and 73,272** (`0x701`): `cap(p)` is read from the held TDH day list of `Meta.tdhCycleCurrent` (`Exec::tdh_cap`); from rule 10 check 5 is `ptdh::own::check5` (the holder and the old grant's reads are metered: this replaces the fitted +2,400 of `tx_exec`), and check 6 (`maxRatingsPerRater` 4,096, 0x2704) is wired; both blocks are the refused 0x2704.
* Teacher-forced (`scripts/teacher_forced.sh`, official dump from `valid-60140` filtered to the block range with a 25-line script; the harness cannot seed from a later snapshot because its `Beside` lacks the Ethereum items): 71,499..=76,000 differs only at **75,370**.
* **Next stop: 75,370** (a settle-walk block, off-roster unit): the official pays the account's key-0 award straight into its kind-3 balance (no kind-2 credit, no key-0 `0916` record) and folds the first `0920` entry into the second; we keep a `0916` record and a kind-2 credit (`chain-econ/src/daily/off_roster.rs` `off_unit` `Settle`, paid once with the walk's own credits).

## Results (2026-12-25, 0.3.63): the real replay matches 75,370..=80,447

**This verifies no day.** From `valid-75369` (sidecars via `EXEC_ROSTERS_FROM` / `EXEC_BESIDE_LISTS_FROM`): `executed 5078, state_root matched 5078/5078` (75,370..=80,447, 108 s); kept as `snaps/valid-80447.snap.gz` with `.resume.json` / `.beside.json` (private).

* **75,370** (settle walk, account whose last key folds into its own bucket): official `daily/off_roster.rs` `own_unit` gives `OwnUnit::Leave` when only the own bucket is left, and `leave_record` writes a record only when the own bucket has none ("`None` when it has one, which stays"). The own bucket is not settled in the walk: no release, no kind-2 credit, its 0916 record unchanged, the 0920 entries are the merge of the folded key's entries (nothing vested out of them), the balances stay in kind 3 / 4 for the best-effort walk. We settled it like an ordinary key-0 step (`predict_settle::settle_room`: the leaver branch only handled an own bucket with no record). Fixed.
* **Next stop: 80,448** (`0x606` VOTE_SET, credit source 1 with the pTDH row, 2 bound wallets): RU used predicted 237,900, header 204,900 (33,000 less). The vote meters `vote_set_credit_meter` 7,400 plus the fitted +3,700; official `decisions/credit.rs` reads a pTDH credit only as far as `need` requires (`ptdh::credit`), which this model does not follow. Left to the pTDH lane.
* The teacher-forced cascade from 83,674 was not rerun with this build (the real replay stops first at 80,448).

## Results (2026-12-25, 0.3.65): the real replay matches 80,448..=80,785; every transaction result to 85,394

**This verifies no day.** From `valid-80447` (sidecars via `EXEC_ROSTERS_FROM` / `EXEC_BESIDE_LISTS_FROM`): all 338 blocks 80,448..=80,785 match the header `state_root` (kept as `snaps/valid-80785.snap.gz` with `.resume.json` / `.beside.json`, private). Fixed against the official source (v0.31.18, logic re-expressed):

* **80,448** (`0x606` VOTE_SET, credit source 1, pTDH row, 2 bound wallets, ENTRY scope, amount 179,012): the official reads the credit as `ptdh::credit::credit` (`decisions/vote.rs` `Room::test`, `handlers/decisions.rs` `ptdh_credit`): `cap(p)` (N wallet reads), then the PtdhHolder (one charged read, present or absent), `Out` records only while `narrowKeys > 0`, the first test `need <= max(0, T - out) + inU + inA` answers `own'` without further reads, then the `In` records and the receiving-mask wallets. The model skipped the room test (cap unknown) and used a fitted +3,700; the vote is refused 0x2603 by the official. Now `vote::ptdh_credit` reads the real `cap` from the held TDH day list (`Exec::tdh_cap`) and counts the reads as made; with no hook and no held list the old note stays. RU 204,900 matches.
* **81,503** (`0x502` WAVE_POLICY_REPLACE, wave scope): official `handlers/waves.rs` `wave_policy_replace` and `waves/membership.rs` `is_manager`: the wave's controller is a manager before any read (the 0.29-era model charged the 0403 read), `check_controller` only when a new controller is named (and only the controller may name one, field 5), `expectedVersion` is the Wave's `version` (field 2), a changed admin group is the controller's alone, `NO_CHANGE` 0x100c needs groups, controller and metadata CID all unchanged, a WavePolicy row only when a group changed, the Wave always (version + 1, the new CID). The block changes the CID only: RU 150,800 matches. Regression: `valid-69300` -> 80,447 still `11147/11147`.
* **81,866** (`0x101` refused 0x2101): the +2,400 (48 bytes) of a rule-10 create is the binding's mask bytes, written only by a successful create.
* Teacher-forced (`scripts/teacher_forced.sh`, official dump of `valid-60140` filtered to 80,448..=84,000 by a 25-line script, `--from 80447`): 80,448, 80,449, 81,503 and 81,866 now equal; differing: 80,786, 80,800 and the 83,674 cascade (303 blocks of `0901 x2, 0916, 091f, 0920` only-ours, still the `predict_settle::settle_room` extra unit).
* **Next real stop: 80,786** (day roll 20800, `state_root`): the official settle walk takes the key bucket `b856...` of address account `712ad4f9...` (queue entry `0912 (20799, b856...)` / `0913 (20799, 238)` deleted, new account number 490 in `0003/0004/0005`, its own bucket paid into a kind-2 credit, `0916` / `0920` written, the account pushed to the end of the off-roster list at place 0x9c); our walk does not retire that key (its `0c13` is NAMED, state 1) and instead moves `e03d1ea1...` (0914 / 0915 / 0920 / 0901 differ). The cursor words (`0910`, `091f`) are equal, so the same units are walked: the difference is whether the key is named by the roster of the block's day (`off_the_roster` models only a key whose KeyAuth account is the account itself). Not fixed.
* Transaction results (continue mode) match up to 85,394 (RU 152,850 against 145,300, not looked at); the state cascade from 80,786 is not independent of them.

## Results (2026-12-25, 0.3.67): the real replay matches 80,786..=95,032

**This verifies no day.** From `valid-80785` (sidecars via `EXEC_ROSTERS_FROM` / `EXEC_BESIDE_LISTS_FROM`) every block 80,786..=95,032 matches the header `state_root` and the transaction results (the blocks the data holds, 14,247 heights). Kept (private, never committed): `snaps/valid-80785` (input), `valid-89399`, `valid-91033` and `valid-95032`, each with `.resume.json` / `.beside.json`. The next real stop is **95,033** (`0x140c` ORDER_CREATE, no handler: another worker's).

The answer key now runs from a snapshot past the first eth head: `tools/official-harness` takes `--beside-lists <file.beside.json>` (the `eth_items` and `outbox` frontiers the bodies do not fold; without it the seed check fails at 80,785), and skips a roster list that names a key the state no longer holds. Each divergence below was found by running the official executor from the snapshot just before it and diffing its write set with ours (`scripts/diff_official.py`).

* **80,786** (day roll 20800): not an "off-roster" test at all. The official settle list is partitioned in ranges (`SettleCursor::unlist`, chain-econ `daily.rs`): a leaver's place is refilled from the inside out (the ranges by their ends, the range's last account at `end - 1`, then the list's last), so two leavers in one walk take `0x171` and `0x170` and the newest account shifts down. Ours used one replacement index (`nact - 1`) for both. `predict_settle::ListSim` is the official `unlist`; the walk takes the account that lands at the leaver's place, and the 0910 range ends and the 0914 / 0915 rows follow from it.
* **80,800** (AUTH grant, account with 3 keys, one dropped and one new): official `consensus::auth::write` appends the new keys (step 3) before step 4 removes the ended ones from the list's last index down, so the new key is the "last entry" that fills the hole. Ours removed first.
* **83,674**: the idle off-roster call needs `next < count` (`OffRosterWalk::may_take`); only the finish's `top_up` wraps `next`. Ours wrapped in the call and took a unit the official never takes (the whole "83,674 cascade").
* **85,395** (`0x901` from an address to a PERSON principal): official `transfer::from_address` check 2 (`takes_principal`): under identity policies only a SHARED, ACTIVE principal takes money; else 0x100F field 4, nonce and fee only (RU 145,300, no recipient row).
* **89,400** (settle): an account that retires several keys in one block (3 of 5): the key-0 entries and the bucket count accumulate; ours merged each retire against the pre-state.
* **91,034** (`0x501` WAVE_CREATE with no controller named): official `check_controller` reads nothing for the signer itself and wants a PERSON for another; ours charged 3,700.

## Results (2026-12-25, 0.3.69): the real replay matches 95,033..=113,346, the tip of the bodies

**This verifies no day** (only the Watcher marks a day verified). From `valid-95032` (sidecars via `EXEC_ROSTERS_FROM` / `EXEC_BESIDE_LISTS_FROM`) every block the data holds from 95,033 to 113,346 matches the header `state_root` and the transaction results
(`executed 18314`, one run, 5.5 min; the data holds 14,247 + ... heights, gaps in the Watcher export are skipped). Kept (private, never committed), each with `.resume.json` / `.beside.json`: `snaps/valid-103174`, `valid-107471`, `valid-112314`, `valid-113346`.
The full ranges of days 20805 (95,127..=97,996), 20806, 20807, 20808, 20809, 20810 (109,477..=112,349) match, and 20811 (112,350..) up to the tip 113,346 (its end is not in the data). Day numbers are the TDH apply days (`[tdh-dump] block N day D`).
The official answer key (`tools/official-harness` from `valid-95032` with `--beside-lists`, `--roster-resume-days 20797..20805`, `EXTRA_TDH_DAYS=20792..20811`) matches every header 95,033..=103,175, 112,315..=112,316, so each divergence below is ours. Fixed against the official source (v0.31.18, logic re-expressed):

* **96,690** (`0x701` RATING_SET of a WAVE target, RU 3,700 short): official `handlers/wave_rep.rs` has no admin-group test (ours charged the admin group's reads, a model fitted to block 48,305 where the two "group reads" were two wallets) and reads `cap(p)`'s wallets once like a principal rating. Only `isMember(readGroup)` (free for a zero group) and the wallets are charged.
* **103,175** (`0x607` POLL_CREATE): the Poll's last byte is `origin` (NATIVE = 1), ours wrote 0.
* **107,472** (`0x502` WAVE_POLICY_REPLACE, RU 11,100 = one 222-byte WavePolicy row short): `resolve_admin` of a version-0 admin group reads the Group and then its GroupDef; the prefetch (`want_resolve_admin`) did not list the GroupDef, so the replace failed 0x2401 in the mini store instead of succeeding.
* **112,315** (block end, a vote of the day before the roll): official `consensus/naming.rs` `Named::namer` names a key only if its KeyAuth is NAMED **and it is on the roster of the block's day**; a key that left the roster at the roll earns no `0912` unit weight for a vote of the day before (ours credited it). A vote of an epoch older than the block's has `w` 0 (`consensus/votes.rs`), also made explicit.
* `tests/official_work.rs` 0x114: the official table's 33,600 counts the reserve and `Balance[reservePayer]` reads present; the official transaction starts at `base - step_reserve_reads` = 26,200 and the handler adds each read at what it finds (`chain-exec tx.rs start_op_work`, `merges::step_reserve_reads`). Ours is the start value, not a bug; the test now says so.
* Of the earlier open items, the vote-scan rows at 97,998, the rows at 86,479..86,486, the 0x901 +7,550 RU at 85,395 / 85,399, the rule-19 rows 109,441 and 112,314, ORDER_CREATE and PTDH_REVOKE / END_SET all execute inside this range and match; PTDH_RATE 0x804, a signed 0x1009 (RandaoMix, epoch clock) and the nft lots / seed / identity binding / gift fee / receipt_end paths do not occur in the bodies and stay untested here.
* **Next stop: 113,347.** The bodies end at 113,346 (the Watcher export `110,587..113,346` is the tip); anything later needs a newer export, and the TDH list of day 20812 (derived: `docs/CLOUD-REPLAY.md` day 20792 note; the lists held end at 20811).

## Watcher replay offline (2026-12-26)

`examples/watcher_replay.rs` drives the Watcher's own `ExecCheck` (the code `LightNode::replay_run` uses, not `execute`) from the pinned seed (state after 37,414) block by block over the cloud bodies, and derives every missing TDH day with `tdh_derive_live::derive_day` (the Watcher's derivation: eth logs, chain AddressBinding groups, verified against the on-chain item before it is written). Usage: `watcher_replay DATA_DIR WORK_DIR TO`, with `MEME_IDENTITIES_FILE` / `MEME_WAVES_FILE` (private) and `RESUME_FROM=<height>` to restart from a kept snapshot. The data folder has no eth logs after block 26,553,065, so the harness falls back to the public RPC (`MEME_ETH_RPC`).

What had to change for the Watcher path to match the cloud path:

* 54,978: with no held day list the pTDH holder read (+3,700 RU) stays (`vote.rs`); the test uses a synthetic vector.
* Days >= 20792 are derived by the Watcher: the wallet groups are the chain's own `0102` rows grouped by principal, taken at the FIRST block of the UTC day (not the item block). Each derived day equals the on-chain wallet root, token root, counts and total, or it is not written.
* 60,643: roster derivation needs the wallet leaves (`derive_roster_next_l`).
* Rules 13/18: commitment slots 11 (ethInputRoot) and 15 (outbox) and the beside lists are carried in `ExecCheck`.
* 66,391: the rule-13 handle-fix import needs the private `handleFixes-<hash>` file beside the identities file (genesis folder).
* A replay waiting for a TDH list (`waiting_for_tdh_list`) retries the block after a restart.

## 115,180 and the offline Watcher path to the end of the data (2026-12-26, 0.3.71)

**This verifies no day** (only the Watcher marks a day verified). The offline Watcher path (`examples/watcher_replay`, the code `LightNode::replay_run` uses, days >= 20792 derived by the Watcher from public Ethereum data and the chain's wallet groups) stopped at 115,180 with `state_root_mismatch`. Found with the official answer key (`tools/official-harness/run-from.sh` from `valid-113346` with `--beside-lists`, which matches every header 113,347..=115,190) and `scripts/diff_official.py` against `meme-node execute` from the same snapshot (115,180: `0703` value, `0707` key, `0708` extra, `070a` missing).

* **115,180** (`0x701` RATING_SET of a WAVE target, `targetKind` 2, `matter` field 1, the rater's first wave rating): the rating family of a wave target lives under axis 3, and so does its **rater list**: the new rater takes `0707 03 <index>` with the index and the count in `070a 03` (official `ratings::lists`), not `0707 01 <index>` and the `raters1` word of the `0708` scan. Ours used the matter field for the list and the scan record (and `070a 03` was not even read into the block's working set). `exec/money.rs` now keeps the list under `km = totals_axis(tk, matter)` (`rater_count` / `set_rater_count`, `070a 03` deleted at 0) and `tx_exec` loads `070a 03` and the `0707 <km>` scan. The wave ratings before this block had an empty list, so nothing earlier moved.
* **115,189**: the expiry queue item 0x0F33 NAMESPACE_CLEANUP (a revoked session key's namespaces; `items::clean_namespaces`): lanes folded into the principal's `nonceFloor`, Nonce records and the SessionKey deleted, 75,300 RU of system work (`block_end::expiry`).
* **115,223**: the TDH list of day 20812 (the cloud path has none; the Watcher path derives it: 11,227 wallets, 10,263 identities, equal to the on-chain item).

Results: `meme-node execute` from `valid-113346` (cloud path, lists held to day 20811) now matches 113,347..=115,222 and stops there for want of the day-20812 list. The offline Watcher path (`watcher_replay`, `RESUME_FROM` a kept snapshot, derived days 20792..=20812 stored) matches **60,455..=117,496**, the end of the data (the first part 37,415..=60,500 was run again from the bundled seed with this build), 20 daily applies (60,679 day 20793 ... 115,223 day 20812). The handle-fix file of 66,391 is read from the genesis folder (see docs/FOLLOWER.md, "The handle fixes file").

## Live tip while a day list is pending (0.3.72)

**The stall (Watcher 0.3.71 on the Mac).** The live check, seeded at 57,812, matched 57,813..=60,564 and then showed `halted: gap: the executor is at height 60564, block 119529 arrived`. The blocks 60,565.. were stored; the executor had been waiting for a
day list (or had just restarted with that wait armed), live blocks went on arriving, and the first live block that reached `ExecCheck::step` with no failure to wait behind hit the old `gap` halt, which nothing ever cleared.

What changed:

* `ExecCheck::step`: a block above `height + 1` is **skipped with a plain reason** ("catching up: ..."), never a halt. `LightNode::exec_behind_tick` (run from `exec_tick`, every follower poll) plans the refetch of blocks that are not stored
  and re-plans a refetch that could not start or stopped (every 60 s); the stored blocks are run in order by `run_from_disk` / `refetch_use_local`, which also take blocks from the recent window and saved bodies (a live block that arrived while it ran).
  A wait for a day list (`waiting_for_tdh_list`) resumes by itself after the list is derived or fetched, and the backfill goes on to the tip, then block by block.
* The background replay's goal is the **verified tip** (not the live check's start): one process runs 37,415..tip, writes matched runs for every block (green only when the recomputed state root equals the header's), and says what it waits for.
* Status text (`light.exec.plain`, `verification_summary`, `exec_replay.plain`): "The ledger check is now at block X of Y: waiting for the day-N token-holder list ... / running the stored blocks in order (n to go) / up to date".
* An entry in `exec-failures.json` written by an OLDER version is marked `resolved_at` (kept, never removed) once this version has recomputed and matched its block.

Test (offline, the Watcher's own `ExecCheck`): `SNAP=<scratch/snaps>:113346 LIVE_SIM=1 SAVED_DAYS=1 SAVED_DAYS_UPTO=20811 ETH_RPC_ONLINE=0 watcher_replay <replay-data> <work>/light 117496` starts from `valid-113346`, offers the live tip (block 117,496) to the executor
while a day list is pending and every 1,000 blocks, takes the saved list when it "arrives", and exits 1 unless the executor ends matched at the tip. Unit/integration tests: `tests/light_exec_seed.rs`
(`a_block_ahead_of_the_executor_is_skipped_not_halted...`, `a_live_block_arriving_during_the_backfill_is_followed_after_it_and_nothing_halts`).

## A divergence mark of an older version is retried (0.3.74)

0.3.72 marked the executor store diverged at 118,068 (`exec-diverged.json`, 172 bytes, no version); 0.3.73 fixed the block but refused to start the executor on that store ("executor level OFF ... delete the directory to reseed it"), so the ledger check never ran. Now a mark written by an OLDER version (the file carries a `version <v>` line since 0.3.74; none counts as older) is retried at start: the store (which applied the bad block and cannot go back) is **renamed** into `<store>-aside-<ts>-h<height>/` (the mark becomes `exec-diverged-<ts>.json` there; nothing is deleted), the executor restarts from the newest kept snapshot below the failed block (or the seed directory), and the entries of `exec-failures.json` stay, marked `resolved_at` only once the block matches again. A mark of the running version is final (no loop). The background replay keeps its own store (`exec-replay`), so the live store's mark never blocks it.

Offline test: `SNAP=<scratch/snaps>:113346 SAVED_DAYS=1 SAVED_DAYS_UPTO=20811 ETH_RPC_ONLINE=0 RESTART_SIM=118068 watcher_replay <replay-data> <light> 120418` (the verified day folders `light/tdh/day-<N>` of the Watcher beside the data): at 118,068 the block is applied with a wrong header root, the mark is rewritten without a version, the executor is reopened from the kept snapshots (116,226 here) and the run must reach 120,418 matched. Result: matched 116,227..=120,418, 118,068 included. Unit test: `tests/light_exec_retry.rs`.
