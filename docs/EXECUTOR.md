# EXECUTOR: a chain follower that re-executes blocks

`meme-node execute` loads the 37414 state snapshot into the on-disk store (`src/diskstate.rs`) and then, for every canonical block, derives
the block's write set by itself, applies it to the store, computes both state tries incrementally and compares the resulting
`StateCommitment` with the `state_root` of the block header. It stops at the first block that does not match and prints the family and key
of the first diverging write.

```
meme-node execute --data <spec/data> --state-dir DIR [--from 37414] [--to 38240] [--report report.json] [-v] [--no-borrowed]
```

- `--data`: the spec repo's `spec/data` (needs `bodies-all/*.gz` and `canonical-chain.txt`). State fixtures (`state-snapshot-37414.snap.gz`,
  `state-log-commits.jsonl.gz`) come from `--sf`, then `<data>/state-full`, then `testdata/state-full`; the rule schedule from
  `<data>/../extracted/genesis/schedule-v1-v5.bin` or `testdata/state-full`.
- `--from` is the height of the snapshot (37414, the only state the archive has); the first block executed is 37415. `--state-dir` must be new.
- `--no-borrowed` takes no input at all from the real commits (the proof that the named inputs below are the only ones).
- Library entry: `meme_node::execute::run`; test: `tests/execute.rs` (set `MEME_DATA`).

## Result (2026-11-29, release build, 4-vCPU VM)

| Measure | Value |
|---|---|
| Blocks executed (37415..=38240) | 826 |
| `state_root` equal to the header, block by block | **826/826** |
| Derived write set equal to the real commit, op for op | 826/826 blocks, 94,997/94,997 ops |
| Final tries | 4,606 app leaves, 4,475 registration leaves |
| Peak RSS | 52.6 MB (`VmHWM`), state on disk 11 MB |
| Wall time | about 8 s (snapshot load, chain stream from the gzip chunks, 826 blocks, 826 incremental roots) |

`meme-node verify-all` is unchanged (R4 826/826 PASS, 33 PASS as before).

## What one block does (`src/execute.rs`, `src/state_predict.rs`, `src/predict_*.rs`)

1. Read: the canonical block (`canonical-chain.txt` roots, matched by the recomputed block root), its body, and the parent slot.
2. Writes, in the order of STATE-TRANSITION V0..V13, computed from the pre-state (`DiskView` over the store, the `View` trait), the body and the header:
   V1 RANDAO mix and its pruning; V2 checkpoints 0c18/0c19; V3 fee-share windows 0a06/0a07 and the fee market 0a05; vote credits 0911/0912/0913;
   V4 0c12/0c15 vote touch; V5 FFG epoch step (0c1a, A/B roll, justification, finalization); V6 TDH attest items and the daily apply
   (0001, 0d03, 0d08, 0d09, the day-2 deletes) and the 0d0c clean-up; V7/V11.1 section-4 grants; V11.2 the 22:00 roster fix and the lapse
   sweep (`roster_derive::fix_predict`); V11.3 the roster scan (0c16); V11.5 the 010d binding scan; V12/V8-V10 the settlement walk (amounts,
   vesting, balances, retire, removal, off-roster list) and the registrations (0914-0917); V12.4 zeroed units; identity numbering.
3. Apply the ops to the `DiskState` (`apply_commit`, WAL + LSM). When the block writes `0c17[D+1]` the next day's roster and key weights are
   rebuilt from the new state (`derive_roster_next`), as the fix does.
4. State root: both trie roots from the incremental cache (`triecache`), the Beside accumulators folded from the block body (TxHistory leaf,
   TdhCycleAcc leaf of a daily apply, b32; built from the canonical blocks 1..=37414 at start-up, `beside.rs`), the roster roots 0c17[D] and
   0c17[D+1] read from the new state, the rule-schedule root and rule at the slot, epoch and next-day slot, hashed as `StateCommitment`
   (`state::commitment`) and compared with the header's `state_root`.
5. On a mismatch the first differing write against the real commit (key order) is reported with its family; if the writes equal the real
   commit, the divergence is reported as a non-trie word (Beside, roster root, schedule, rule).

Transactions (body section 6) are not executed: a block with a transaction stops the run with `unsupported: block with transactions`. The 25
op handlers of `src/exec` need the envelope effects (fee debit, nonce, `tx::prove` marker, signature work, auth; OPS-GAPS.md) and a map-backed
store, and no block of the archive range holds a transaction (checked: 0 of 826 have section 6), so the state of every block is explained
without them. This is the one part of "ops via src/exec" that is not wired.

## Inputs derived in this change (formerly read from the real commit)

| Input | How it is derived now | Evidence |
|---|---|---|
| Roster-scan pace (how many candidates per block) | V13.2: `n = max(1, floor((2,000,000 - walk work) / 20,000))`; the walk work is returned by the settlement step of the same block (the scan runs after it) | blocks 37882..37889: 1,1,1,1,17,100,100,74; test `scan_pace_matches_the_observed_blocks` |
| Settlement-index registrations (the real 0917 puts) | V12.5 / SETTLEMENT.md 17: a key is registered in the block that creates its first 0912 unit if the account has no 0917 entry for it; `n` = the account's 0914 next number (1 for a new account), units in creation order | 4 registrations, all ops equal |
| Key retire and account removal of the walk (the real 0916 and 0914 deletes) | [INF, 3 observations]: a bucket retires when its key's 0c13 record is state 2 or its account left the candidate list (0c12 number 0); an account is removed in the block whose key-0 step finds no bucket left; the removal changes the walk order, so the plan is iterated to a fixpoint | 3 retires, 3 removals, all ops equal |
| TDH clean chunk size n | already derived (47 per block, 1 while the settlement walk uses the budget); the old "taken from the commit" note in the R4 text was stale | 0d0c rows equal |
| Off-roster step charge at day end | the key-0 step of a removed account is the ordinary dispatch (nstate 2, payout charge of its kept kind-4 balance): `14,800 + 22,700 + 5,700 + 14,800 = 58,000`; this gives walk work 1,653,900 at 37886, the figure of `settlement_check.py` | 37886: 17 candidates |
| Identity numbering keys | `0003[3||0]`, `0004[3||0x00..0||num]`, `0005[3||0x00..0||address]` are built from the counter; only the address is an input | 37882 |

## Inputs still borrowed from the real commit

Both are TDH-thread values (the Ethereum-derived account weights of a TDH day); the archive holds no raw Ethereum data after day 20784 and the
`0d03` item holds only roots, so they cannot be derived here. They enter through `predict_sys::Borrowed` (built per block from the commit
by `Borrowed::from_commit`), are counted, and are the only thing the executor reads from the commit log besides the failure diagnosis.

1. **TDH account weight leaf of the applied day** (`0c12` weight, u64): written to `0c12`/`0c15` at a section-4 join (a new account) and
   by the roster-scan pass for every candidate (STATE-TRANSITION V11.1, V11.3, V12 input 3). 304 lookups in the 826 blocks (the first
   at 37874, the first block after the day-20785 apply). Existing accounts keep their old weight in blocks that do not scan.
2. **Identity-number address** (`0005` key, the address the 010d scan numbers when it finishes): from the day's identity list (V12 input 1).
   1 lookup (37882). The block that numbers is also identified by the presence of this input.

`--no-borrowed` makes this visible: the run then matches 459 blocks and stops at 37874 with family `0c12` (the weight written at a join).

## Fixtures that are not the commit (public chain data, read-only)

- `state-snapshot-37414.snap.gz`: the snapshot the store starts from.
- `day-rosters.txt` (BLS-fitted key set of every day up to 20784, `consensus::rosterfit`) and `roster-current-20784.json` (key weights and
  active flags of day 20784, the public `/chain/roster` body): the committee shuffles and credited weights of day 20784 need them; the
  executor checks them against the snapshot's own `0c17[20784]` (N and W) before the first block. Day 20785 is derived from the state at
  the fix (`derive_roster_next`).
- `schedule-v1-v5.bin`: the embedded rule schedule (schedule root and rule per slot).
- `canonical-chain.txt` and `bodies-all/*.gz`: the canonical block roots and the blocks.

## Limits

- Start is the 37414 snapshot; the archive has no state below it (R6).
- The range ends at 38240, the last commit of the export. Past it there are no borrowed inputs: `--to 39199` still matches every header root up to
  38436 (196 more blocks, with no commit data at all) and stops at 38437 (slot 42367, 05:03 UTC of day 20785), where the block holds two
  section-4 grants (joins), whose TDH weight leaves only the commit has; there is no commit to diff there, so no family is named.
- Section 6 transactions (see above), `Rejoin` (section 4 kind 3, no commit in the window) and rule-6 behaviours are not exercised by this range.
- The retire/removal rule is inferred from three events (two accounts that left the candidate list, one state-2 key of an account that
  stayed); an account or key that leaves the index for another reason is not modelled.
- The pre-state of a retire test is read at the start of the block, so a lapse sweep and a retire of the same account in one block would be
  ordered by the model, not by the binary (not observed).
