# EXECUTOR: a chain follower that re-executes blocks

`meme-node execute` loads the 37414 state snapshot into the on-disk store (`src/diskstate.rs`) and then, for every canonical block, derives
the block's write set by itself, applies it to the store, computes both state tries incrementally and compares the resulting
`StateCommitment` with the `state_root` of the block header. It stops at the first block that does not match and prints the family and key
of the first diverging write.

```
meme-node execute --data <spec/data> --state-dir DIR [--from 37414] [--to 38240] [--report report.json] [--trace trace.tsv.gz] [-v] [--no-borrowed]
```

- `--save-resume`: when the run ends consistent (every executed block matched, or it stopped before applying a block it cannot execute), checkpoint the store and write `exec-resume.json` into `--state-dir`. The Meme Watcher's executor level starts from such a directory (docs/LIGHT-MODE.md, "Executor-verified level"). The store may hold identity records (43511+): local only.
- `--trace FILE`: a deterministic gzip TSV, one row per executed block (height, header and computed `state_root`, match flag, write-set size, deletes, SHA-256 of the ops, ops per family). The 1785-block trace for 37415..39199 (1785/1785 equal) is kept in the spec repo as `spec/data/executor-trace-37415-39199.tsv.gz` (columns in `spec/data/executor-trace-README.md`, checker `spec/tools/executor_trace_check.py`), so the spec side can check the range without running the Rust port.

- `--data`: the spec repo's `spec/data` (needs `bodies-all/*.gz` and `canonical-chain.txt`; the chain data is not stored in this repo, see `docs/CHAIN-DATA.md`; the tests read it from `MEME_DATA`). State fixtures (`state-snapshot-37414.snap.gz`,
  `state-log-commits.jsonl.gz`) come from `--sf`, then `<data>/state-full`, then `testdata/state-full`; the rule schedule from
  `<data>/../extracted/genesis/schedule-v1-v5.bin` or `testdata/state-full`.
- `--from` is the height of the snapshot (37414, the only state the archive has); the first block executed is 37415. `--state-dir` must be new.
- `--no-borrowed` does not load the real commits at all (diagnostics only: `write sets equal` reads 0). The result is the same, since no input is borrowed any more.
- Library entry: `meme_node::execute::run`; test: `tests/execute.rs` (set `MEME_DATA`).

## Result (2026-11-29, release build, 4-vCPU VM)

| Measure | Value |
|---|---|
| Blocks executed (37415..=38240) | 826 (1785 with `--to 39199`, all roots equal; 2182 with the 2026-11-29 export, to 39596) |
| `state_root` equal to the header, block by block | **826/826** |
| Derived write set equal to the real commit, op for op | 826/826 blocks, 94,997/94,997 ops |
| Final tries | 4,606 app leaves, 4,475 registration leaves |
| Peak RSS | 52.7 MB (`VmHWM`) with the commit log loaded, 37.3 MB with `--no-borrowed`; state on disk 11 MB (13 MB at 38437) |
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

## Transactions (body section 6, `src/tx_exec.rs`)

Blocks past the archive carry transactions (the first is 39596, spec PR #94, STATE-TRANSITION V17). `tx_exec::execute_txs` runs after the system
steps, over the same overlay, and implements only what the spec defines end to end: **0x901 BALANCE_TRANSFER** from a bare secp256k1 wallet
(principal 0, fee mode 3, no auth/eth ref/sponsor, one 65-byte signature) to an address word (recipient kind 2), native asset, success path.
Per tx, in the order of V17.4: checks (signature recovers the key id, `notBefore <= slot start <= expiresAt`, nonce equals the stored `0202`
next, maxFee covers the base fee, payer balance covers the fee; a violation is `invalid block: ..`), envelope (`0202` = nonce + 1, `0904`
marker when the signer has none), handler (credit the recipient's `0901 02` first, number a new address with `0003/0004/0005` kind 3 at the
block height, then debit the sender), RU = 90,000 + 55,300 + 50 x the bytes of new records, fee = bytes x p1 + RU x p2 from the pre-state `0a05`
prices, fee debit from the sender, FEE_POOL (`0901 0b`) credit, `0a07.unassigned` += fee, result leaf `(txId, 0, 0, fee, RU)`. At block end
the unassigned fees move into the block's own `0a06` share (`amount`, `unassigned` back to 0) and `0a05` is updated from the bytes and RU
used (decrease branch with divisor 8, `T = min(max, target x elapsed)`; an increase is refused).

The executor checks the tally against the header: resource 1 and 2 `used` and the results root (f10); a difference stops the run as
`tx results: ..`. Everything else is a clean stop with a named reason, never a panic and never a guess: `unsupported: op 0x101
IDENTITY_CREATE` (any other op), `unsupported: BALANCE_TRANSFER of a principal-bound tx`, other envelope/key/fee modes, a recipient of kind 1
(a recipient bound to a principal is credited at its kind-2 row, see the 47814 section at the end), and every failure path (nonce 0x301, 0x1007, 0x2901, 0x1009, ...: no failure leaf was ever seen on chain).

**0x301 CAPABILITY_GRANT** (STATE-TRANSITION V48, `tx_exec::grant_tx`): a key grant (granteeKind 1) of a principal-bound tx (keyType 1, one 65-byte secp256k1
signature of a wallet bound to the principal, fee mode 3). Same order as above, with no `0904` marker; the handler is `exec::grant::grant` run by
`exec::run::apply` on the keys it reads (`Op::check` first), writing `0301`, `0201`, `0101` (sessionKeys + 1, grants + 1), `0003/0004/0005` of kinds 6 and 7,
and the queue-1 item (`1102` {0x0f31, expiresAt, grantId}, `1104`, `1101`, per STATE-FAMILIES-DECODED 1.2). RU = 90,000 + 57,000 (+ 12 x len(`0109`)) + 50 x new
bytes (incl. the 146-byte `0202` of nonce 0). The 7 archived rule-6 grants (vectors `testdata/grant-vectors/grant_enroll.json`, `tests/grant_exec.rs`) reproduce
RU, fee, txId and the results leaf. **Fee payer (V48.6, open):** `--fee-cover signer|anchor|waves|by-rule` (waves = V51.2: signer unless its kind-1 funds < fee; the report names the 0901 kind 1, 2 or 0xf and signer/anchor for each differing key) (default `by-rule` = the principal's anchor wallet at
rule 7 and above, the signer wallet below); on a divergence the report prints, for every differing `0901` key, whether its holder (first 4 bytes only) is the
signer or the anchor. Still refused with `unsupported:`: a session-key signer (keyType 2/3: ed25519 message, `lanesUsed` bump of the signer's `0201`), an
unbound signer wallet, a co-signed policy account, kinds 1 and 15 of the fee-cover read, a failed handler (0x2204, 0x2301, ...), a grant to a principal.

| Block | Result |
|---|---|
| 39596 (one 342-byte transfer, nonce 2, new recipient) | RU 167,950, fee 3,234,400,000,000,000, results root = f10, **state root = f8** (vector `tx_live_39596.json`; the write families of the trace row are `0003:1 0004:1 0005:1 0202:1 0901:3` plus the block-level ones) |

The credit side of V17.5 was decided by the state root of 39596: of the eight combinations of (FEE_POOL credit, `0a07.unassigned` += fee, fee
added to the block's `0a06.amount`) only "FEE_POOL credit + `0a06.amount` += fee, `unassigned` left at 0" (candidate (b) of V17.5, equivalent to
`pool_add` followed by the block-end assignment of `unassigned` to the block's share) reproduces f8. This is a root match without a commit:
no state log exists for height 39596 (the 2026-11-29 export has `state-log-commits-41571-42366` and the 41570 snapshot of six families only), so the
individual writes of 39596 (the numbering number, the exact balances) are checked through the root, not against real commit bytes.

## Block-end fee payout (STATE-TRANSITION V18, FEE-MARKET 18; `src/fee_payout.rs`, `tx_exec::fee_block_end`)

Replaces the earlier guess (`assign_unassigned`, `0a06` flag reading). Spec PR #97 decoded `awards::block_end`; the executor now runs it at the end of
every block, after the block's transactions:

1. The base fee is `pool_add`ed at the tx (FEE_POOL `0901 0b` and `0a07.unassigned`); nothing else happens at the tx.
2. For each credited vote of the block in order (slot, key, weight = the key's roster weight of the vote slot's day, account from `0c13`): a slot with a live
   share pays `floor(amount * w / totalWeight)` (256-bit intermediate), `paid += payout`; a repeated (slot, key) is failure 0xe, `w > totalWeight` or
   `paid + payout > amount` is 2.
3. Shares below `(epoch(S) - 1) * 8` are deleted; `O` = unpaid rest of the kept shares; `P >= T` and `P - T >= O` (0x13), newest kept slot `< S` (0x12).
4. New share for S: `amount = P - T - O` (P = FEE_POOL after the block's `pool_add`s), `totalWeight` = sum of the roster weights of S's committee,
   `paid` 0; the tail's `nextSlot` = S; every live share is rewritten; `0a07 = (oldest, S, 0)`.
5. Each non-zero payout: FEE_POOL debit, kind-4 credit (`0901 04`) to the vote's bucket, owner `K(T("6529.KeyBucket.v1") || account || keyId)` (the account
   itself for key id 0), no enrolment.

The layout correction is applied: the first u128 of `0a06` is the fee amount (not the first-in-epoch flag), the second the committee weight. The old
rule (flag = epoch head) gave the same bytes on 37415..39199 because the dust that returns at expiry (1 wei) is exactly what `P - T - O` yields.
The 15 vectors of `spec/conformance/vectors/fee_payout.json` (`fee.block_end`, `fee.pool_split`) run in the conformance runner (1007 vectors, 0 fail,
`testdata/conformance-vectors/fee_payout.json`); numeric failure codes in `expected.error` are now compared exactly.

Result with the export in `MEME_DATA` (spec main `spec/data`, which now holds `bodies-all/bodies-39200-42391.txt.gz`, `headers-39200-42391.txt` and a
`canonical-chain.txt` to 42391): **37415..=40671 all match the header `state_root`** (3257 blocks, including 39596 and the whole payout of its fee over the
voters of slot 43548 in the blocks after it), the trace is byte-identical to `executor-trace-37415-39199.tsv.gz` and `executor-trace-37415-39595.tsv.gz`,
26.8 s, peak RSS 70 MB. **The run stopped at block 40672 before the day-roll change** (slot 44640, first block of day 20786: ops `0910 0916 0d05 0d06 0d07 0d0a 0d0b 0c18` and the
day-roll deletes; `state_root` differed; fixed by the section below, the run now stops at 40678). It is a day-roll write, not a fee one (the fee families 0a06/0a07/0901 are equal
through the roll as far as the root can show). The state-log commits 41571..42366 and the 41570 snapshot are therefore not reached (nothing was compared with them).

Unverified: the amounts paid at 39597.. are checked only through the state roots (no commit exists between 38240 and 41570); the tip path
(`credit_fees`, proposer namer != 0) is not implemented (all archived txs have tip 0; a non-zero tip is routed to the pool like a base fee); a vote of a retired key is
given weight 0 (inferred); a vote whose day's key weights are unknown for a live share stops with `unsupported: fee payout for a vote of slot ..`.

## The day roll (STATE-TRANSITION V20, `tools/day_roll.py`; `predict_sys::day_roll_cursor`, `tdh_clean`)

Spec PR #99 (spec main `spec/data` with the export) pins what the first block of a chain day writes. Two mechanisms, both read from the binary:

1. **0910 settle cursor** (`SettleCursor::day_boundary`): for every epoch-start slot S in (parent slot, block slot] whose day is past the parent's day,
   `n_b := (prev_day + 1 == day) ? n_c : total` and `n_c := total`, written only if a field changed. It runs in the slot advance, before the block's own
   votes and registrations, so `total` is the pre-block count (the registrations of the block add to `total` only). This replaces the old
   `n_c := 0c17[day-1].accounts` (290 at 40672; the right value is `total`, 287 here: 286 at 38240 plus one account registered since).
2. **`attest::clean` is the last system step** of the block. Budget = 2,000,000 minus what the settlement walk and the roster scan spent (`scan_pass` returns the
   candidates it handled, 20,000 each), cap 1,024 items. Entry cost (A + B) x 4 for a root c != 0, x 2 for c = 0 (A = 3,700, B = 6,900); the next entry is taken only
   while `used + 4 (A + B) <= budget` (the first entry of a call is always taken); a finished round costs 3 (A + B) more and the call goes on with the next eligible
   round of `0d0c` (`b < day or a < applied`, list order). `0d05`/`0d06` are deleted only for entries with c != 0 (the old code also emitted two absent-key
   tombstones for the c = 0 entry). Result: 47 entries per block with the whole budget (47 x 42,400 = 1,992,800), 1 while the walk uses the budget.

At 40672 this deletes `0d0b` and `0d07` for idx 246..292 (47 entries of the 293 of round (20785, 20785), idx 291 has c = 0), `0d05` and `0d06` once, and sets `0d0a := 246`;
`0c18` is a delete only (its put for the epoch start is written by 40673). The 22 vectors of `spec/conformance/vectors/day_roll.json` (`dayroll.cursor`,
`dayroll.called`, `dayroll.clean_eligible`, `dayroll.clean_chunks`) are in `testdata/conformance-vectors/day_roll.json` and run in the conformance runner (1029 vectors, 0 fail).

**Result** (spec main `spec/data`, `--to 42391`): **37415..=40677 all match the header `state_root`** (3263 blocks; 40672, the day roll, and the five following
47-entry chunks 40673..40677 included). The trace is byte-identical to `executor-trace-37415-39199.tsv.gz` and `executor-trace-37415-39595.tsv.gz`, 27 s, peak RSS 70 MB.
**The run stopped at block 40678 before V21** (slot 44646): the block that finishes the clean-up round of (20785, 20785) with its last 11 entries. Write set: `0910 0911 0912:35 0913:33
0914 0915 0916:33 0917 0a05 0a06 0a07 0c10 0c11 0c12:33 0c15:33 0c19 0c1a 0d05 0d06 0d07:11 0d08 0d0a 0d0b:11 0d0c`; `state_root` differs, no commit exists to diagnose with.
What was excluded (on the 40678 root, a run per variant): dropping any whole write family (24 families, none restores the root, so no spurious write); the round finish
variants (0d0a put 0 instead of delete, 0d08 kept, 0d0c left unchanged, no `0d05/0d06` delete, 10 entries instead of 11, the next round (20785, 20786) cleaned in the same call:
none restores the root; the last two are also wrong at 37844). So the cause is a wrong value or a missing write that is not part of the clean-up or the day roll. Not
reached: the 41570 six-family snapshot and the state-log commits 41571..42366 (nothing was compared with them).

Unverified: `total` at 40671 is derived by the executor's own registrations (287), the only check is the root of 40672; the c = 0 branch (half price, no tally delete) is
checked by the root of 40672 through one entry (idx 291), multi-round chunks and the 1,024 cap have no archived event (vectors only).

## Round finish and the off-roster step of a re-registration (STATE-TRANSITION V21, `tools/round_finish.py`; `predict_sys::off_roster_remove`, `walk_remove`)

Spec PR #100 explains block 40678 (slot 44,646): (a) the round finish of (20785, 20785) with its last 11 entries is exactly the write set of the two archived finishes
(37844, 37877), which `tdh_clean` already emitted (`0d0b`/`0d07` idx 0..10, `0d05`/`0d06` once, `0d0a`, `0d08` deletes, `0d0c` = [(20785, 20786)]); (b) the block registers
idx 288 (account 447b79e4.., the first registration in the chain's history of an account that is **on the off-roster list**, removed at 37886), and
`awards::list_account_in` first calls `off_roster::remove`. That was the missing write: `registry` now, for a new account (no `0914`) with no `091a` (currency switch) record and a
`091e[account]` record, applies `OffRosterWalk::remove` on the triple of `091f` (slot move rules of the spec, `walk_remove`): `del 091d[last]`, `del 091e[acct]`, `put 091f`
(at 40678: count 7, next 5, left 0, slot 6 = last: `091f = (6, 5, 0)`, no move). An inconsistent list (no place record, other account in the slot, count 0) writes nothing.

**Result** (spec main `spec/data` with the export, `--to 42391`): **37415..=40708 all match the header `state_root`** (3294 blocks: 40678 included, and the day-20786 TDH
apply of 40708 with its 106 clean entries), the trace is byte-identical to `executor-trace-37415-39199.tsv.gz` and `executor-trace-37415-39595.tsv.gz`, 28 s, peak RSS 70 MB.
`tdh_clean` now returns its work and the per-round report `(a, b, entries, finished)` (used by the vectors).

The 30 vectors of `spec/conformance/vectors/round_finish.json` are in `testdata/conformance-vectors/round_finish.json` (1059 vectors, 0 fail): `rf.walk_remove` (9, `walk_remove`),
`rf.offroster` (6, push model + `off_roster_remove`), `rf.register` (5, the real `registry` over a map pre-state, with the off-roster list, `under_way`, an existing account),
`rf.clean` (9, the real `tdh_clean`: counts, list, spent, per-round result; the round-level write order of `ops_head` is rebuilt from the report). **Not ported:** the one `replay.cmd`
vector (`round_finish.py --check`, 52 checks over the 38240-era commit log in the Python state model); the test allows exactly that kind to be not implemented. Its subject
(clean steps 37838..37877, the registrations, the off-roster pushes) is covered by the executor, whose write sets equal the real commits op for op on 37415..38240.

**Block 40709** (the first settlement walk since 38240) is the divergence of this section; see the next one for what restores it.

## The walk start at 40709 (STATE-TRANSITION V22) and two rules found behind it (`docs/SPEC-PROPOSAL-WALK-START.md`)

Spec PR #101 (V22) pins `SettleCursor::begin`: `n_a := n_b := n` with `n = n_c` (the account count the day roll stored; `n_b` only for a batch of several days), `to_day := D`, `idx := flag := 0`;
`from_day`, `total` and `n_c` are not touched and `0c17` is not read. At 40709: `(from 20784, to 20785, total 290, n_a = n_b = n_c = 287)`; the walk covers `idx < min(total, n_a)`.
`predict_settle::settle` takes `n_c` of the idle 0910 (it read `0c17[day].accounts` = 290 before; the old reading kept 37874 only because both were 286). `predict_sys::walk_ready`,
`walk_range_end`, `walk_begin` are the gate and the cursor model, run by the 22 vectors of `walk_start.json` (`walkstart.ready` 10, `walkstart.range` 4, `walkstart.begin` 7; the
`replay.cmd` vector is the one more kind without a Rust port: 1081 vectors, 0 fail, 2 not implemented; with the 2 vectors of spec PR #104, `rf.clean` blocks 40709 and 40713, 1083). V22 alone does **not** restore the root of 40709. Two further rules were found with the
header root as the only oracle (`try_variants`, below); each is a candidate write set tried against the real `state_root`, one hash per candidate:

1. **A grant drops the key rows that were already ended** (block 40709, account `c07a67f5..`: rows 0 live, 1 and 2 ended since day 20781; the grant lists the live key again). The old rule
   rewrote the two ended rows with the new end day and kept `0c12.listed` = 3. The root matches only if the two `0c13` records and the `0c14` rows 1 and 2 are deleted and `0c12.listed` = 1
   (`predict_sys::grants`, tail rows only; an interior hole keeps the old behaviour, not observed). Cross-check independent of the root: `0c12` of the account at 41570 and in every real commit
   that rewrites it (41581, 41591, ...).
2. **A state-2 key that holds a unit of the settled day does not retire** (block 40711, key `67155742..` of account `af096605..`, unit worth 1,022,794,738,574,991,884,104 wei): it is settled
   as an ordinary key step. `retires()` now also requires `0912[day|key]` absent. Cross-check independent of the root: with the retire that skipped the share, `0902.issued` at 41570 was short by
   exactly this amount; with the rule the 41570 snapshot is equal in all 652 records. Merging the share into key 0 at the retire (several shapes) does not match the root of 40711.

**Result** (data folder = spec main `spec/data` plus the export branch contents, `bodies-39200-43316`): **37415..=40717 match the header `state_root`** (3303 blocks, 30 s, peak RSS 73 MB);
the trace is still byte-identical to `executor-trace-37415-39199.tsv.gz` and `-39595.tsv.gz`.

**The 40713 cause was not the walk and not the round finish: it was the 010d binding scan** (V11.5/V13.3). A phase runs while `step < c1`, with `c1` = the count of the SECOND pair of the day's
item (`scan.rs::bs_call`: `s.step < s.pairs[1].1`). The archive items all have `c1` = 4, so the executor hard-coded 4 steps per phase (`predict_sys::bind_scan`). The item of day 20786 has
`c1` = 13 (0x0d), so at 40713 the scan must stay in phase 1 (step 4 -> 5, ...), not go to phase 2 step 1. `bind_scan` now reads `c1` from the record (`pairs[68..72]`). With it 40713..40717 match
(010d at 40713..40718 = phase 1 step 5..10); the spec's finish write set of V21.2/V25 was right all along. Excluded on the way (all on the root of 40713): 21 whole families, 16 round-finish
shapes, 12 walk limits.

**Next divergence: block 40718** (slot of the sixth walk block of day 20785, cursor (199,1) -> (222,1), 23 steps, work 2,018,300; 010d step 10; derived 315 writes: 0901 x116, 0912 x50, 0c12/0c15 x27,
0913 x23, 0916/0920 x23, 0a06 x15, 0910 0911 0902 0c10 0c11 0c19 0c1a 010d 0a07 0a05). Predicted `e131a775..`, header `1b99f47b..`. Excluded on its root: removing any one derived op, deleting any other pre-state key,
turning any put into a delete (`EXEC_TRY_SCAN=1`, 0 matches), 010d at steps 8, 9, 11, 12, 13 or phase 2 step 1 or not written, walk stopping after 20, 21, 22, 24, 25, 26 steps (the rule gives 23).
Still open: a value-level difference or a multi-op change inside this block; no real commit exists for it (the export has none between 37879 and 41570).

**Family-level diff note on 40718 (time-boxed search, 2026-11-30; not solved).** Re-checked after PR #82: the trace of 37415..=40717 is byte-identical (decompressed) to `executor-trace-37415-39199.tsv.gz` and
`-39595.tsv.gz`, and all 3303 header roots 37415..=40717 match; 40718 is the first mismatch. What 40718 does that no matched walk block (40709..40717) did, family by family:
- **0912/0913/0911: the first new settlement unit while a walk is open.** 40709..40717 create no unit (the day-20786 count in `0911` stays `0xea` from 40708 to 40717); 40718 creates `0912[20786|326f6817..]`
  (account `5489cd03..`, idx 195, weight 1,469, index `0xea`, `0913[20786|0xea]`, `0911` count `0xeb`, `0911` sum += the block's share weight 0x02fd1479) and, by V12.1, `0916[acct|key].b := 20786` on a key
  that the walk had already settled in 40717 (`b = c = 20785`, `nxt` false then). V12.1 was verified on blocks that settle nothing; a unit created behind an open cursor is new. Variants tried on the root (all `no`): the
  0916 record unchanged / `c` = 20784 / 20786 / `a` = 0 / 2, the unit with weight 0 / doubled / one proposal, `0911` count unchanged / +2, no new unit at all.
- **Votes (0c12 0c15 0c19 0c1a 0912 0911):** one vote item (slot 44683, 28 non-zero seats, 27 credited); the repeated seat is `f9f5edea..`, the proposer of 40716/40717, whose own single-seat vote for that slot was
  in 40717. Crediting that seat again does not match either (predicted `39404346..`). Repeated seats are common in matched blocks, so this is not a new rule by itself. The 27 `0c12` / `0c15` writes all change the
  same bytes as in 40717 (t_last), the proposer `a1a358d0..` only gains one proposal.
- **0901 0916 0920 0913 (walk):** idx 199 key 0, idx 200..222 key 1 (23 steps, work 2,018,300 as at 40715); no state-2 key, no lapsed account, no skipped (`c >= D`) bucket, no removal in the range; one step has a
  unit of weight 0 (`47f20b5d..`, x = 0), which also occurred at 40713. 0901 kind 2/3 puts 23 + 23, kind 4 deletes 13 (balance paid) + 33 (absent), no kind-4 put (the fee shares are 1 or 2 wei, payouts floor to 0).
- **010d:** phase 1 step 10, the first step past 9; the item of day 20786 is the first with non-zero third and fourth pairs (1,260 pairs, 3 actors; 20785 had 1,258 and 0) and 13 changes. `bindings::step` (items:
  `Day::members`, `binding_of`, 0101 principal writes, `numbers::next`) and `bindings::merge::step` (run after it each block) are not modelled beyond the `010d` counter; a write of those families (0101, 0003..0005
  kind 1, merge work records) at step 10 would be a missing write, which none of the removal scans can find.
- **Search done on the root:** every single op removed, every other pre-state key deleted (9,281), every put turned into a delete, **every pair of ops removed together (49,455 variants, `EXEC_TRY_PAIRS=1`, 0 matches)**,
  the 13 value variants above, plus the earlier lists (010d at steps 8..13, walks of 20..26 steps). So the difference is a value that is not a copy of a pre-state value, or a write the executor does not emit.
- **Spec-thread hypotheses (PR #106, V27) tested:** (1) the unit creation behind the cursor writes `0916.b := 20786` and keeps `c`: this is what the executor already does (variants above); (2) the pivot key `4885fa65..`
  gets no +1 (strict compare in `settle::share`): applied everywhere it breaks 37874 (the real commits 37874.. diverge in `0901`), so the pivot rule is right in general; a rule limited to this block was not tried;
  (3) kind-4 `w2` of `f7de9075..` (idx 201) and `a126b2ae..` (idx 222): `w2` is the pre-state kind-4 balance as in all matched blocks, no variant tried beyond that.
- **Next step (needs an oracle that is not the root):** a state snapshot or commit near 40718..40735, or the binary's `bindings::step` item path for the day-20786 changes (13) and actors (3). Ordered by
  my confidence: (1) an identity/principal write of the binding scan at step 10, (2) the unit creation behind an open cursor, (3) the repeated own-seat vote of the previous proposer.

**40718 solved (2026-11-30; STATE-TRANSITION V28, spec PR #107; `docs/EXEC-40718-OPS.md`).** Two changes:
1. **V28.3 grant rule** (`predict_sys::grant_compact`, used by `grants`): the slots are visited in descending order; a key that is not in the grant, has state 2 and `day + 2 <= block day` (saturating)
   is dropped by swap-with-last (the last `0c14` record moves into the hole, the moved key's `0c13` slot byte is rewritten, the last `0c14` is deleted, the dropped `0c13` is deleted). The old code handled only
   dropped rows at the tail and wrote every unlisted already-ended key again with the block's day; an ended key that stays (day + 2 > block day) now keeps its record (only a moved slot byte is rewritten).
   Same result at 40709 (c07a67f5 goes from 3 records to 1). The 14 `auth.grant_keys` and 7 `auth.grant_slots` vectors of `grant_keys.json` run in the conformance runner (1105 vectors, 0 fail; the file's
   `replay.cmd` vector has no Rust port, a third one next to `round_finish.json` and `walk_start.json`). Block 40718 has no grant, so this rule does not change its root.
2. **The missing write was `0916[5489cd03..|326f6817..].b := 20786`** (V28.2, `awards::enroll_in` on an existing `0916`): the unit that 40718 creates behind the open cursor (`0912[20786|326f6817..]`). `unit_header`
   (V12.1) ran only in blocks without a walk; `unit_header_open` now runs in walk blocks: `b := max(b, d)` and `c := d - 1` only if `c >= d` and `d >= open_day` (the walk's `to_day + 1`, inferred; the `c` branch
   is not observed). Variants on the 40718 root: `b` only matches; `b` and `c` both 20786, `c` 20784, `a` 0 or 2, `c` only: no. The earlier note that the executor "already writes `b := 20786`" was wrong: in a walk block it
   wrote nothing for that key.

**Result:** 37415..=40720 all match the header `state_root` (3306 blocks; 40718, 40719 and 40720 included), the trace is byte-identical to `executor-trace-37415-39595.tsv.gz` over its 2181 rows. **Next divergence: block 40721**
(predicted `1e2ece82..`, header `590b5863..`; V28.1 puts the last phase-1 call of the 010d scan at 40721), not investigated.

**Diagnostic hooks** (environment, no effect when unset; `src/execute.rs`): `EXEC_TRY=<jsonl>` with `EXEC_TRY_H=<height>` evaluates alternative write sets of one block
(`{"name":..,"ops":[[key_hex, value_hex|null],..]}` per line): each is applied, the root compared with the header's, the store restored; `EXEC_DUMP=<file>` writes the block's derived ops;
`EXEC_TRY_PAIRS=1` (with `EXEC_TRY`) tries every pair of ops removed together (about 12 minutes for 315 ops); `EXEC_TRY_SCAN=1` (with `EXEC_TRY`) also tries, on the derived write set, removing each op, deleting each other pre-state key and turning each put into a delete; `EXEC_CONTINUE=1` keeps going after a mismatch (and prints, for blocks with a real commit, the first differing write); `EXEC_DUMP_AT=<height>`, `EXEC_DUMP_FAMILIES=<file>`, `EXEC_DUMP_PFX=<hex,hex>` dump
the store's families (default: 0c12, 0c16, 0c17, 0001, 0904, 0902, 0910) after a block, for comparison with a snapshot (`state-snap-*-families.txt`).

## 40721 and beyond: the 010d call is budgeted, the off-roster step is not in its budget, the kind-3 Rejoin (STATE-TRANSITION V29, V11.7)

**Result:** 37415..=43510 all match the header `state_root` (6096 blocks, 57 s, peak RSS 167 MB); the trace is byte-identical to `executor-trace-37415-39595.tsv.gz` over its 2181 rows. Next divergence: 43511 (rule-6 identity import, V26; modelled since, see "Rule 6" below: 37415..=43543 match, the next divergence is 43544).

1. **40721: the 010d call is a budgeted loop (V13.3 "loop control", `tools/binding_scan.py bs_call`), not one item per block.** The walk of day 20785 ends in 40721 (work 1,745,300), leaving 254,700 of the 2,000,000 system budget to
   `bindings::step`. An item costs 14,800 + 7,400 x (members - 1) (0 members: no work), an iteration repeats while the remaining budget is >= 22,200, a phase change or end of pass always repeats, the first iteration is unconditional.
   With the members of the 13 changed wallets of day 20786 (`[1,1,1,1,1,3,3,1,1,1,1,1,3]`, spec `data/binding-scan-20786.json`, `predict_sys::bind_members`; 1 for any other day) 40721 runs phase-1 item 12, the phase change and phase-2 items 0..11 and leaves
   **phase 2, step 12** (found with the header root as oracle first: phase 2 step 12 was the only one of ph2 steps 1..14 and ph3 0..2 that matched); 40722 runs phase-2 item 12, `end_pass` (done := 20786) and the roster scan starts in the same block with the rest of the budget (98 candidates).
   `predict_sys::bind_scan` is now a port of `bs_call` (it runs after the settlement walk in `sys_items`), returns the work it spent, and that work is added to what `scan_pass` and `tdh_clean` see.
2. **The off-roster step of the walk finish is not part of the budget `bindings::step` sees**: `predict_settle::settle` returns `(walk work, off-roster work)`; the budget is 2,000,000 minus the first (1,745,300 at 40721, not 1,803,300). The scan pace keeps using the total (37886 unchanged).
3. **43301: Rejoin (section 4 kind 3) of an account that had left the candidate list** (08f1f366.., removed by the walk of 40721): `0c12` day := item day, number := `0c16` count + 1, t_first := the block's slot start, `0c15[number-1]` appended
   (weight, listed count, t_last of the `0c12`), `0c16` count + 1 (`predict_sys::rejoin`). Modelled from this one commit (the export has the real commit for 43301); only the removed-account case (number 0, item day = block day) writes.

Diagnostics added: `EXEC_DIFF_ALL=1` prints every key that differs from the real commit (not only the first).

## Rule 6: the identity import, 43511..=43543 match (STATE-TRANSITION V31, `src/predict_import.rs`, docs/IDENTITY-IMPORT.md)

**Result (run-5 data folder):** every header `state_root` 37415..=**43543** matches (6129 blocks, 65 s), the write set equals the real commit op for op in all 2,571 blocks that have a commit (43511..43543 included), the trace of 37415..=43510 is
byte-identical to the one before this change. (Historic: the next divergence was **43544**, and it was not the import: the settlement walk of day 20786 and the 010d binding scan under rule 6 (new delete forms of `0901`/`0912`/`0913`/`0916`/`0917`/`0920`, `0c12`/`0c15`/`0c16`
of the roster scan, `010d`), none modelled. Test: `tests/execute.rs::rule6_import_matches_the_header_roots_43511_to_43543` (skips without the run-5 folder).

What changed in the executor:

1. **`predict_import::step`** runs after the last system step (`sys_items`, after `tdh_clean`) when `Ctx::import` holds an `ImportOracle`, and takes what the earlier steps left of the 2,000,000 budget (the clean of 43511..43516 leaves 7,200: 7 units).
   The oracle is loaded by `execute::run` from `state-full/state-log-commits-<a>-<b>.jsonl.gz` with `b >= 43647` and is `None` otherwise (no import, blocks before 43511 and `--no-borrowed` runs are untouched).
2. **The import file is not archived, so its unit content is an oracle input read from that state log** (the primary record of each unit: wallets, legacy id, profile cid, handle, reserved handles, delegation records, category names, rating records, rater slots, total keys,
   and the `0101` anchor where it is not the lowest wallet). Everything else is derived by rule, see docs/IDENTITY-IMPORT.md "The import model". `EXEC_IMPORT_SPLIT=log` takes the units per call from the log instead of the meters.
3. **Rule-6 schedule entry** (`predict_import::rule6_schedule_entry`, appended to the 0.27.1 schedule when it ends at rule 5): version 6, the 11 params of the binary's `rule_v6_params` table (0x605, 0x606, 0x607, 0x608, 0x609, 0x60a, 0x613, 0x61b = the import hash, 0x61c, 0x61d, 0x90d),
   natural widths, zero word, activation slot 47520. Found with the header root as oracle (a search over all 2,048 subsets of the 11 rows, two widths, two slots, two words: exactly this one matches); the schedule root commits it and the rule word is 6.
4. **`0911` of a day's first block counts the slots from the day's first slot** (not from the block's slot): day 20787 opens with the empty slot 47520, so the first total includes its committee weight (89,920,348 more than before). Unchanged for every earlier day (the trace of 37415..=43510 is the same).

Where the import is checked: `tests/predict_import.rs` replays all 137 calls 43511..=43647 over a plain in-memory state: 24 families, 0 differing records (see docs/IDENTITY-IMPORT.md). Inside the executor the units per call come from the meters in 43511..43556 and 43558..43559
(the first-unit rule gives the 1-unit calls of the walk); 43557 (8 units) and 43560 (767) were not derived before the walk of day 20786 was modelled (next section: now exact);
with `EXEC_IMPORT_SPLIT=log` the executor's import-family write set equals the real commit in all of 43511..43647 except the 10 kind-3 account numberings of 43556/43557 (the ordinary `numbering` of the unmodelled walk credits).

## Rule 6 continued: the day-20786 walk, the 010d pass and the roster scan, 43544..=43875 match (STATE-TRANSITION V32, `predict_settle`, `predict_sys`)

**Result (run-5 data folder, spec V32 read in full):** every header `state_root` 37415..=**43875** matches (6461 blocks, about 100 s, peak RSS 460 MB); the write set equals the real commit op for op in all 2,887 blocks that have a commit (43511..43859); the trace of 37415..=43510 is byte-identical to the one before this change (and the first 2,181 rows to `executor-trace-37415-39595.tsv.gz`). The import calls come out of the meters alone: 43557 takes 8 units and 43560 takes 767 (both were wrong before: 19 and 766), with no `EXEC_IMPORT_SPLIT`. Test: `tests/execute.rs::rule6_import_matches_the_header_roots_43511_to_43543` now runs 37415..=43875 (skips without the run-5 folder).

The fixes, in the order the header roots forced them. Rule 6 is detected by `slot >= 47520` (`state_predict::RULE6_SLOT`); [INF] marks what the data decide but the spec does not state.

1. **010d under rule 6 (43544)**: the pass of a day is closed at once, `doneDay := day` with zero pairs, no item and no work (`predict_sys::bind_scan(.., rule6)`); one idle put at 43544 and none after. This is the spec's V32.4 and also the reason the roster scan starts in the same call (its gate is `010d.doneDay >= applied`): 0c12/0c15/0c16 of 43544 followed from it with no change in the scan code.
2. **Swap-remove in a key retire (43546)** [BIN path, data for the one retire]: when a retiring bucket is not the last 0917 slot, the last entry moves into the freed slot (`0917[slot]` put, `0917[last]` delete) and the moved key's `0916.n` becomes the slot; a retire of the last slot only deletes it (all archive retires). Not rule-6 specific (`fold_bucket` -> `daily::leave`, V33 item 2). The trigger that ends the key stays [INF] (0c13 state 2 or the account left the candidate list).
3. **No retire charge** (V33 item 3, replaces the guessed 7,400 of the first version): a retiring key is a class-0 key without a unit, 29,600 + 11,400 = 41,000 (`step_cost`), swap or not; no 7,400 atom is on the path. What 43546 needed was something else (the next item): the walk stopped one step late because the key-0 step of the account was priced 14,800 too low. Data: with no extra charge the roots match; the extra can be anything from 0 up (the stop window is 58,000 wide), so "no extra" is the evidenced form, not a measured zero.
4. **Key-0 step of an account whose buckets retired** (V33 item 4, **not rule-6 specific [BIN]**): an account that keeps other keys runs the ordinary key-0 settle, which releases the merged entries (`0916` key-0 record `(0, 0, D)` with the release, kind-2 credit of release + kind-4 balance, kind-3 minus the release), and **its pay_out (+14,800) is charged when the merged release is not zero** (V33.1 `k0pay`; the pre-state `step_cost` cannot see the merge, so the walk adds it: `c0 += P_PAY` when `acct_retires && !acct_empties`). The condition is now `!gone` (the account is not left with state 1), not `rule6`: an account left with no bucket is the state-1 no-op (7,400, writes `(0, 0, D-1)`, pays nothing), and the three archive removals (37876, 37881) have a non-zero merged release that the real chain does not pay; applying the release to them breaks 37876. Both forms agree on every block (the rule-5 side never has an account that keeps keys after a retire). **0920**: written when the new entry list is not empty or the record existed, in both rules (the archive's 37886 key-0 put holds one entry; 43549 has neither list); the old `!rule6` branch that always wrote it is gone, and the data cannot say whether rule 5 would write an empty list without a record because no archive step has one (K20U experiment: both forms match every root).
5. **The 0910 flag is the number of steps still to run in the account** [BIN, V33.5]: `SettleCursor::enter` sets `pending := n`, `bucket_done` decrements it, `account_done` advances `idx` at 0; the stored flag is `pending`. The archive block 37877 stops account 86 with flag 1, 43547 stops the same index with flag 2. The resume skips `steps - flag` steps and pays the 14,800 first-step charge again; the 0910 u16 is 1,024 for any flag >= 1.
6. **Numbers of new kind-3 accounts follow the walk's credit order** (43556/43557) [BIN, V33 item 6: `numbers::assign` at the first credit, so execution order]: `numbering(.., walk_order)`. The permutation of a day beyond these blocks is not reproduced (needs the 0915 ranks).
7. **The off-roster finish path wraps** (43557, V33 item 7; the charge is rewritten by V35, next section): `top_up` with `next >= count` resets `next` to 0 before the step (`091f` `(6,6,0)` -> `(6,1,0)`, slot 0 settled) [BIN + data, not rule-6 specific: the wrap is applied in every rule]. The first version charged this path 58,000 + 7,400 (the only single table-A atom in the window); that is replaced by the V35 decomposition below, with the same work before the scan (831,900) and the same roots.
8. **A grant for an account that left the candidate list (43586)**: `0c16` count + 1 is [data] (0c16 count 308 -> 310). **t_last from the old 0c12 is forced by the root**: one of the two new ordinals at 43586 is a removed account whose old `0c12` (number 0, non-zero t_last) is in our state, and the 0c12/0c15 puts carry that t_last; the roots match. The spec calls it undetermined because the old record is in no commit 42595..43543; here it comes from the snapshot-plus-replay state. The other new ordinal (V33: also a new `0904` put) is a new candidate; the removed-account path is exercised once.

Constants checked against STATE-TRANSITION V33: swap charge 7,400 removed (no effect on any root), key-0 pay_out of the merged release added (14,800), key-0 release condition `!gone` instead of `rule6`, 0920 rule uniform, wrap applied in every rule; the trace of 37415..=43875 is byte-identical to the one before (all 6,461 rows, header roots 6461/6461).

STATE-TRANSITION V34 (applied on top of V33): the key-0 step runs in the 0914 state the walk's retires leave. **State 1** (no key bucket left, `acct_retires && acct_empties`) is the no-op: 7,400 (`P_NOOP`), record `(0, 0, D-1, 0, 0, 0)`, no release, no 0920 put; the archive has exactly three (37876, 37881, 37886) and the code's condition selects exactly them. A removed account's own step is therefore 14,800 + 7,400 = **22,200** (the spec's `REMOVAL_EXTRA`; the code has no such constant, the step is simulated; the earlier model priced it 14,800 + 28,400 = 43,200 and the roots and trace do not change with either value, no removal block is near its walk stop). **State >= 2** is `settle_bucket` of key 0 (22,700 + 5,700, + 14,800 when the merged release + kind-4 balance != 0 = k0pay, required: at 43546 W - L is 13,900 with it, -900 without), record `(0, 0, D, 0, release, kind-4)` and a 0920 put whenever the list is non-empty or existed (none when absent before and after, 43549); the step no longer needs `release > 0` to take that form. Retire trigger (V25.2 / V34.3): the key's `0c13` is state 2 and it holds no `0912` unit of the day; its account stays a candidate (the arm "account left the candidate list", 0c12 number 0, is the 37876 / 37881 removals). Regrant 43586 (V34.6): the old `0c12` is the state-snap-42594 record, `t_last` is kept (`predict_sys::rejoin` and the section-4 grant both keep it; no other regrant differs); spec caveat: that record's `t_last` equals its `t_first`, so "kept" and "old `t_first`" are not separated.

Not exercised and unverified: the second 0910 field `n_a/n_b` after a rule-6 walk beyond the single end at 43557 (matches the root), the wrap charge for a list longer than 7 (`left = ceil(count/7)` accounts per walk end is not modelled; one account per end is), more than one swap in a walk, and the rule-6 pass of day 20788 (the next apply is after 43875).

## Work at the 43557 walk end (numbers for the spec thread; `SETTLE_COSTS=1`)

**Superseded in the off-roster rows by the next section (V35):** the walk subtotal 766,500 and the total 831,900 stand; the off-roster step is now 14,800 + 3,700 + 22,700 + 7,200 + 14,800 = 63,200 plus X 2,200, not 14,800 + 43,200 + 7,400, and the finish steps of 37886 / 40721 are 61,700 / 63,200, not 58,000. The 6,501..7,500 discussion below is kept as the record of what was tried.

`SETTLE_COSTS=1 meme-node execute ...` prints, per settlement call, each step as `idx, step, first-step charge (P_ACCT), step cost, running work` and the off-roster step. The call of **43557** (day 20786, limit L = 2,000,000, resumed at cursor (288, 0), the day ends in it):

| part | work |
|---|---|
| base (`P_BASE`, once per block) | 18,500 |
| account walk idx 288..296 (9 accounts, 18 steps) | 133,200 first-step charges (9 x 14,800) + 614,800 steps = 748,000 |
| walk subtotal (work before the off-roster step) | **766,500** |
| off-roster step (slot 0 of `091d`, key 0) | **65,400** = 14,800 `P_ACCT` + 43,200 + 7,400 (wrap) |
| total | **831,900** |

Steps of the account walk (price, count): key step 43,200 x 6 and 28,400 x 3; key-0 step 28,400 x 8 and 43,200 x 1 (idx 288, the account whose key 0 pays). 28,400 = `P_UNIT_DAY` 22,700 + `P_RANGE` 5,700; 43,200 = 28,400 + `P_PAY` 14,800 (`pay_out` 3,700 + 11,100, charged when release + kind-4 balance != 0). Per account: 288 key1 28,400 + k0 43,200; 289 43,200 + 28,400; 290 28,400 + 28,400; 291..295 43,200 + 28,400 each; 296 28,400 + 28,400 (each first step also carries 14,800).

**Off-roster finish steps, model values** (one account per walk end; `top_up` and the cursor wrap are arithmetic and charge nothing, V34.5):

| walk end | slot | step | extra | work of the step |
|---|---|---|---|---|
| 37886 (archive) | 4 | 14,800 + 43,200 | 0 | 58,000 |
| 40721 | 5 | 14,800 + 43,200 | 0 | 58,000 |
| **43557** | 0 (wrap) | 14,800 + 43,200 | **7,400** | **65,400** |

So `top_up` itself is not charged; the 14,800 is the account's first-step `P_ACCT`, the 43,200 is `settle_bucket` of key 0 as an ordinary 1-day step (22,700 + 5,700 + pay 14,800), and 7,400 is our whole model of the span. The root check cannot separate the extra: any value in the window (6,500, 7,500] gives the same scan and import counts at 43557, and 43560 then takes its 767 from the write meter.

**The 6,501..7,500 extra as `run_days`** (span D - c = 6 days for the slot-0 key-0 record c = 20780, D = 20786, against the 1-day 58,000): our one-day step already holds the flagged range once (`P_RANGE` 5,700), so the extra is what the further days add, from table A per-day entries 500 / 1,000 / 3,700 / 1,500 / 1,500. The code does not simulate `run_days`; these are the combinations of those atoms that land in the window, for the spec thread to test against its loop reading:
- uniform per further day, 5 further days (6-day span): 1,500 per day = 7,500 (a 1,500 entry per day, or 500 + 1,000 per day);
- uniform per day over all 7 calendar days 20780..20786: 1,000 per day = 7,000;
- a second flagged range: 5,700 + 1,000 = 6,700, 5,700 + 1,500 = 7,200, 5,700 + 500 + 1,000 = 7,200;
- two 3,700 entries = 7,400 (the single table-A atom `+0x118` we use; 2 x 3,700 is the same number).
7,400 is therefore not unique: 7,000, 7,200, 7,400 and 7,500 all fit and none is excluded by the roots.

## Off-roster account step at per-call level (STATE-TRANSITION V35; `settle::offroster_step`, `run_days_key0`, `SETTLE_COSTS=1`)

The off-roster step of a walk finish is `Walk::walk`'s own charge, not the `chunks` charge of an ordinary key-0 step: **14,800 (first step of an account) + 3,700 (first account of the call) + 22,700 (receiver == the account; 33,300 for another receiver, no `run_days`) + `run_days` + `pay_out`**. `run_days` of the key-0 step (no listed days) is 5,700 once the span reaches the flagged range (day >= 20,775, `VEST_FROM`) and **+1,500 once for a span of 2 or more days**; `pay_out` is 14,800 (direct), 7,400 (claim mode, a `0919` record with mode 2: none exists on chain) or 0 (release + kind-4 balance zero). The old 65,400 (14,800 + 43,200 + 7,400 on the wrap) is gone. `SETTLE_COSTS=1` prints one line per off-roster call with the components.

| call | day | slot | key-0 `c` | span | run_days | pay | step | + X | work before | total |
|---|---|---|---|---|---|---|---|---|---|---|
| 37886 | 20784 | 4 | 20783 | 1 | 5,700 | direct 14,800 | 61,700 | 2,200 | 1,595,900 | 1,659,800 |
| 40721 | 20785 | 5 | 20783 | 2 | 5,700 + 1,500 | direct 14,800 | 63,200 | 2,200 | 1,745,300 | 1,810,700 |
| 43557 | 20786 | 0 (wrap) | 20780 | 6 | 5,700 + 1,500 | direct 14,800 | 63,200 | 2,200 | 766,500 | 831,900 |

So the two earlier finishes were not 58,000 each: 37886 is 61,700 (V35 formula, 1 day) and 40721 is **63,200 (2 days)**, both inside their windows; their roots and the 43557 root are unchanged. All 6,461 header roots 37415..=43875 match and the trace of 37415..=43875 is byte-identical to the one before this change (the work only moves the scan pace and the import split inside the same windows).

**Answers for the spec thread.** (a) Slot 0's key-0 release is **payable, direct pay** (14,800): the model's predicate (vest release of the span c+1..D plus the kind-4 balance != 0) is true on our state and the key-0 `0916` record and the kind-2 credit the model writes equal the real 43557 commit op for op; no `0919` record exists on chain (0 records), so claim mode cannot apply; "no pay" would put X at 16,101..17,100. (b) Receiver class **self** (22,700 + `run_days`): the credit goes to the account's own kind-2 bucket in the real commit; another receiver would put X at 12,701..13,700 and write the credit elsewhere. (c) **40721 spans 2 days**: c = 20783 in our state (derived from the snapshot plus the replay whose roots all match), D = 20785, 63,200; V34.5's "1 day if c = 20784" is not the case.

**X = 2,200 (window 1,301..2,300), not attributed.** Measured with the executor: charging X on every off-roster call, 1,300 breaks 43557's import split, 1,301..=2,300 match all 6,461 roots, 2,400 breaks 43557 (the 63,200-step total must lie in (64,500, 65,500]); at 37886 the roots accept 0..=2,400 and break at 3,000, at 40721 they accept 0 and 2,400. Where X can and cannot sit:

* **Not a per-block step.** The pre-scan work of a block with no walk is 0 whenever the scan takes 100 candidates (`floor((2,000,000 - W) / 20,000) = 100` needs W = 0): 43558, 43559 (237 -> 137 -> 37 remaining) and the archive's 37887 and 37888 are such blocks, with the queue, the 010d call, the merge step and the rating scan all idle. A fixed per-call charge of `queue::run` (rule 6: it runs after `attest::clean`, outside this window anyway), `bindings::step::step` (our model: an idle 010d spends 0, the loop's `BIND_MIN` 22,200 is a continue test, not a charge), `bindings::merge::step` or `ratings::scan::run_priced` (only when the schedule holds op 0x701) would show there as W > 0. So X belongs to the finish block, not to those four steps, unless one of them charges only while the walk finishes or an off-roster account is pending (not read in the spec).
* **Candidates inside the window** (table A / B atoms: 130, 500, 1,000, 1,500, 3,700, 5,700): 1,500 alone (the `+0x48` / `+0xb0` / `+0x128` / `+0x190` price: a second multi-day leftover, e.g. of a second `run_days` range or of the claim/receiver side), 500 + 1,000, 3 x 500, 2 x 1,000, 4 x 500, 1,000 + 500 + 500, 1,500 + 500, and 130 x k for k = 11..17 (1,430..2,210). 2,200 itself is not a sum of these atoms (2,200 = 130 d + 500 a + 1,000 b + 1,500 c has no solution), so the executor's 2,200 is a placeholder inside the window, not a decoded price; any value in 1,301..2,300 gives the same roots. The 37886 call allows the same set (0..2,400 contains it), so one per-call constant is consistent; a wrap-only X (charged only at 43557) also matches every root and is not excluded.
* What would settle it: the per-call work of `Walk::walk`'s set-up and of `SettleCursor::finish` / `off_roster::top_up` (the call that runs between the walk of `chunks` and the off-roster account), read from the binary; or a second off-roster finish with a different span or class (the next day's finish, 43875+).

**Tried and rejected: X = 1,500 x m with m = walked key steps whose settled-day range is 2+ days (spec V35.5 reading).** Implemented as `+1,500` on every walked key step that runs `settle_bucket` with `day >= c + 2` (`c` = the 0916 dword at +12 of the key bucket in the pre-state, `c != 0`), `OFF_X` dropped, run over 37415..=43875 with `SETTLE_COSTS=1` (data folder = spec `spec/data` + run-5 files). Result: **m = 0 at every walk block of the archive, including 43557**. Over all 40 walk calls (days 20784, 20785, 20786: the 37874..37886 walk, 40721, 43544..43557) the 1,037 key-step lines (fixpoint re-plans included) have a span `day - c` of exactly 1 (1,002) or 0 (35, `c == day`: nothing to settle); none has 2 or more days, none has `c == 0`. At 43557 the 9 key steps of the final walk call (accounts 288..296) are all 1-day; walk subtotal stays 766,500, off-roster step 63,200, work before the scan **829,700**, below the window (830,801..832,000 i.e. 766,500 + 63,200 + 1,301..2,300). Effect on the roots: first divergence at 43557, the import count of the 0003 record (5,097 predicted, 5,095 real; 2 units too many), as expected for X = 0. So this rule gives X = 0 on our pre-state, not 1,500: the "+1,500 once per key step with a range of 2+ days" is not what the missing work is, or the range of a key step is not `day - c` of its 0916 record (a key step here always settles exactly the day, because the previous day's walk ended with every key at c = day - 1). The code is unchanged (`OFF_X` = 2,200 stays, all 6,461 roots match, trace byte-identical).

Constants kept in `predict_settle::OFF_X` (2,200, per call) and `settle::{P_FIRST_CALL, P_MULTI, VEST_FROM, P_CLASS_OTHER, P_PAY_CLAIM}`; `run_days_key0`, `offroster_step` and `pay_nonzero` are the new functions (the 108 vectors of `tools/rule6_walk.py` `offroster_step` / `run_days_work` cover the spec side; the executor's key-0 case equals them for d0 >= 20,775 and for the one-day archive spans).

## Data folder: export runs (`data::body_chunk_files`, `data::canonical_heights`)

The chain export is cumulative: run 1 is `bodies-all/bodies-39200-42391.txt.gz` + `headers-39200-42391.txt`, run 2 (commit `115edad` of the data/chain-exports branch) adds blocks 42392..43316 as the
superset `bodies-39200-43316.txt.gz` + `headers-39200-43316.txt` (the first run's files stay next to it). `MEME_DATA` = the spec repo's `spec/data` plus the contents of the export branch.
All readers (`execute`, the light replay `light::archive`, `verify-all`, the fork-choice replay) take their chunks from `data::body_chunk_files`, which drops a chunk whose range lies inside
another chunk's range (the highest range wins, no block is read twice), and the canonical chain from `data::canonical_heights`: `canonical-chain.txt` (the export branch's ends at 42391),
extended past its last row by the parent walk over the chunks that reach beyond it (used only if the walk lands on the last listed root at height + 1; otherwise the follower reports `no data:`).
`canonical-chain.txt` therefore does not need regenerating for a new export run. State logs: the commit diagnostics read `state-log-commits.jsonl.gz` and every
`state-log-commits-<from>-<to>.jsonl.gz` (41571..42366, 42595..43288).

## Canonical chain past the archive

`canonical-chain.txt` ends at 39199 in spec main (42391 on the export branch). `data::canonical_heights` (used by every reader, see "Data folder" above) derives the chain past its last row by the parent walk
from the highest block (at most `--to`) over the chunks that reach past it, and uses it only if the walk lands on the last listed root. Run 1 gives 39200..42391 uniquely (3,203 records), run 2 42392..43316.

## Inputs derived in this change (formerly read from the real commit)

| Input | How it is derived now | Evidence |
|---|---|---|
| Roster-scan pace (how many candidates per block) | V13.2: `n = max(1, floor((2,000,000 - walk work) / 20,000))`; the walk work is returned by the settlement step of the same block (the scan runs after it) | blocks 37882..37889: 1,1,1,1,17,100,100,74; test `scan_pace_matches_the_observed_blocks` |
| Settlement-index registrations (the real 0917 puts) | V12.5 / SETTLEMENT.md 17: a key is registered in the block that creates its first 0912 unit if the account has no 0917 entry for it; `n` = the account's 0914 next number (1 for a new account), units in creation order | 4 registrations, all ops equal |
| Key retire and account removal of the walk (the real 0916 and 0914 deletes) | [INF, 3 observations]: a bucket retires when its key's 0c13 record is state 2 or its account left the candidate list (0c12 number 0); an account is removed in the block whose key-0 step finds no bucket left; the removal changes the walk order, so the plan is iterated to a fixpoint | 3 retires, 3 removals, all ops equal |
| TDH clean chunk size n | already derived (47 per block, 1 while the settlement walk uses the budget); the old "taken from the commit" note in the R4 text was stale | 0d0c rows equal |
| Off-roster step charge at day end | the key-0 step of a removed account is the ordinary dispatch (nstate 2, payout charge of its kept kind-4 balance): `14,800 + 22,700 + 5,700 + 14,800 = 58,000` (V35: 61,700, + the 3,700 of the first account of the call; the 1,653,900 of `settlement_check.py` is inside the same window) | 37886: 17 candidates |
| Identity numbering keys | `0003[3||0]`, `0004[3||0x00..0||num]`, `0005[3||0x00..0||address]` are built from the counter; only the address is an input | 37882 |

## Inputs still borrowed from the real commit: none

Both inputs that were borrowed are now derived from public data (spec PR #78 and #80); the run reads nothing from the commit log
(`--no-borrowed` does not even load it; with it the figures below are identical).

1. **TDH account weight leaf of the applied day** (`0c12` weight, u64; joins and the roster-scan pass, V11.1, V11.3): `predict_sys::TdhWeights`
   reads `spec/data/tdh-account-weights-20785.json` (also kept at `testdata/consensus/`), the `identity_final` per account of the day-20785 TDH
   table that the spec repo derives from public Ethereum logs (`tools/tdh_derive_days.py`, 307 accounts, totals equal the kind-1 item of 37873);
   an account absent from the table has weight 0. The Rust side loads that derived table; it does not recompute it from the raw logs. The 304
   lookups from 37874 all match the real commit (826/826 write sets still equal).
   Past 39199 (`predict_sys::TdhTables`, spec PR #92): the executor loads every `tdh-account-weights-<day>.json` and
   `tdh-account-weights-all-<day>.json` of the data folder (and `testdata/consensus/`). The table is selected by the **applied day** the state
   carries (`weight_of(applied, ..)`), so the 20785 -> 20786 switch happens in the block that applies the day-20786 item, never by the block's
   clock; day D's table is the TDH at the last second before D starts. Day 20786 has the 307-account table and the 11,198-wallet `-all-` table;
   the `-all-` one is used (it equals the narrow one on its accounts, checked at load) so an account that joins after 39199 is priced. Both are
   DERIVED, not checked against the chain. A block that applies a day with no table stops the run with `no data: TDH weights of day D`; a
   `--to` beyond the archive reports `no data: no canonical block H` (blocks before it still count). The kind-1 item of a block is compared
   with `tdh-daily-item-derived-<day>.json` when one exists (`derived_item_checks` in the report; informational). The derived cycle records
   (`cycle-record-derived-<day>.json`) are not read: the TdhCycleAcc leaf comes from the block's own item.
2. **Identity-number address** (`0003/0004/0005`, V15.1): `numbers::assign` numbers an address at its first credit, so the block numbers every
   address that receives a `0901 02` balance put and has no kind-3 `0005` record (`predict_sys::numbering`, run after the settlement step). At
   37882 this is 2c13b2cd.. (the registry account the walk reaches). Credit order is not kept by the overlay (key order is used); the archive has
   one numbering, so the order is untested.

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
- The commit export ends at 38240, the archive's block data at 39199 (canonical chain). Past 38240 there is no commit and no input from one;
  `--to 39199` matches every header root, 37415..=39199 (1785 blocks, peak RSS 52.8 MB, about 14 s). The three rules found past the export
  (found by skipping single writes of the block and watching the header root; no commit was needed):
  1. **Settlement unit of a retired key (blocks 38437, 38441..38600).** A vote seat or a proposal of a key that is not listed after the block's
     authorization items (0c13 state 2, or retired by a section-4 grant of the same block) earns no `0912` unit weight and no proposal count.
     Its account's `t_last` renewal (0c12/0c15), the participation bit (0c19) and the FFG weight (0c1a) are still credited. Block 38437 joins c8bc8b83..
     (key 671557.. retired) and the key votes in the same block: the one extra `0912` put was the whole root difference; the key keeps voting and
     proposing (38651) with state 2 until the end of the archive.
  2. **Source test of a vote (block 38601).** A vote is credited only if its source checkpoint equals the stored justified one of its epoch
     (current justified for a vote of the block's epoch, previous justified for the epoch before, after this block's epoch step). 38601 carries
     the first vote with a right target and the wrong source (src 5314, expected 5315). Until then the source test never discriminated.
  3. The vote and proposer rules are applied through `predict_sys::retired_keys` and the `listed` test in `state_predict::predict_inner`.
  The 38438 snapshot (six families) equals the derived state after block 38438 (all 634 records), and the 0c13/0c14/0c21/0c24 puts of both
  joins equal `spec/data/grant-38437-writeset.json` byte for byte.
- Section 6: only the 0x901 success path (see Transactions); `Rejoin` (section 4 kind 3, no commit in the window) and rule-6 behaviours are not exercised by this range.
- The retire/removal rule is inferred from three events (two accounts that left the candidate list, one state-2 key of an account that
  stayed); an account or key that leaves the index for another reason is not modelled.
- The pre-state of a retire test is read at the start of the block, so a lapse sweep and a retire of the same account in one block would be
  ordered by the model, not by the binary (not observed).

Run-2 checks: the light verifier over 39200..=43316 (4117 blocks) refuses 0 and fails 0; `verify_all` B1-B8 pass on the 43477-block archive. One run-2 rejoin (day 20786, key `3f465f15..`) is by a key whose pubkey is in neither `validator-pubkeys.txt` nor an archived grant; its key is in the spec's `validator-pubkeys-registry-extra.txt` (V25.4, 37 keys of the `0c13` registry records), which B8 (`data::registry_extra_pubkeys`, from the data folder or the copy in `testdata/`) and the light key map (`light::refdata`) now load; a line is kept only if its key id recomputes from the 48-byte key. B8 still counts a rejoin by a key without any known pubkey apart.

## RATING_SET (0x701), V52 fee cover, session keys (spec V55 / V56 / V58)

- `0x701` with targetKind 1 runs (`exec/money.rs::rating_set`): RU = sigWork + 71,600 + 3,700 x N bound wallets + 12 x len(0109) + 50 x new bytes. `tests/rating_exec.rs` runs the 17 non-wave, non-viaGrant vectors of `rating_identity_ru.json` (`testdata/rating_identity_ru.json`) through the handler and matches every RU.
- The 0x210c branch (status 3/4 target may only shrink), the category creation (0705 + kind-4 number) and the 0x1001 / 0x2701 / 0x2703 / 0x100f codes are modelled. `Op::check` lets targetKind 2 through at rule >= 7 (`Rules::waves`).
- Explicit `unsupported:` gaps: targetKind 2 (`wave_rep::set`: 11,100 + 3,700 per group read of `Reader::is_member`, V58.4), a running 0709 job (`scan::reducing`), `check_scope` against grant scopes, `rating::spend_grant` of a grantee and the viaGrant source (opt-in `--guess spend-grant`), and `cap::cap` (needs TDH wallet leaves: the 0x2702 test is skipped with a note, `Hooks::cap_unchecked`).
- Fee payer: `--fee-cover` now defaults to `v52` at rule >= 7 (`src/fee_cover.rs`, the 67 `fee_cover.json` vectors run in the conformance pack); rule < 7 keeps the signer-pays path. `anchor` / `signer` stay selectable.
- Session keys (ed25519, keyType 2): admitted as far as decoded; the `lanesUsed` bump is a [INF] and can be switched with `--guess lanes-used`.

## HANDLE_CLAIM (0x103), spec V58.2 / V59

- `0x103` of a principal-bound tx (wallet or session key with the op in its capability) runs `exec/h1xx.rs::handle_claim` through `exec::run::apply`; it reads `0101`, the `0105` rows of the new and the current handle and (when a handle is given up) the queue-1 head/bucket, and writes `0105` new, [`0105` old as a status-2 reservation + the `0f32` cooldown-end queue item], `0101` (handle), plus the envelope `0202`. No numbers, no Meter charge. RU = sigWork + 43,800 (+ 12 x len(`0109`)) + 50 x new bytes; block 46946 (9-char handle, nonce 0) = 148,150 (`tests/handle_exec.rs`, `testdata/rule7_ru.json`).
- The `0105` key is length-prefixed (`0105 || u32 BE len || handle`, record 123 + h); the handler used the unprefixed key before and was corrected (`h1xx::handle_key`).
- A failed claim (0x2103 taken, 0x2104 reserved, 0x1001 stale) is refused as `unsupported:` like every failed handler (no failure leaf seen on chain).
- 0x604 SUBMISSION_CREATE is executed (`exec/submission.rs`, spec V57.2 / V60 / V61, rules >= 7, principal-bound like 0x103/0x701). Order: version test (0x1001) -> `is_member` (3 x 3,700) -> put 0603 (entry id = `object_id(txId, 0, 0x603)`, value 231 + 4 bytes, `entry_value`) -> put 0610 (`decision || index u32 BE`, value entryId) -> put 0605 (count + 1) -> put 0601 in place (flag at offset 41 := 1, entryCount u32 at offset 305 + 8 g, + 1) -> `numbers::assign(kind 10, scope 0)` (0004, 0005, 0003). RU = 90,000 + 62,900 + 3,700 x reads + 50 x bytes = 202,650 at 47059/47062 (unit tests: `exec::submission::tests`, expected write set 0603 333, 0610 138, 0605 in place, 0601 in place, 0004 151, 0005 151, 0003 rewritten).
- Inferred, kept as named constants / notes in `exec/submission.rs` (not pinned by V61): `ENTRY_CONST_U32_3`, `ENTRY_CONST_U8_4`, `ENTRY_CONST_U8_7` (the constant slots of the entry, read from `Entry::to_fields` and `create`; meanings unknown); `DEC_OFF_SUBMIT_GROUP` (slot 5 GroupRef taken as the submit group; slot 6 as the vote group); `DEC_OFF_VERSION` (slot 1 u32 taken as the config version tested against `expectedConfigVersion`); the member word (the author principal) and the 0404 row's kind/side bytes (any row of `(group, version)` whose member word is the principal counts); only the first group is tried and only a group without clauses (0402 value 65 bytes) is evaluated, a group with clauses stops with a named Gap; `numbers::assign` scope = 32 zero bytes; `now_ms` for slots 10 and 17 (the second word of the context pair; `height` is the first); value integers big-endian.
- Not evaluated (they only reject, and a rejected tx never reaches a block): 0x2601, 0x2501, 0x2606, 0x2608 (decision state/windows), 0x2605 / 0x2615 (entry limits; the 0x2615 limit is `Rules+0x456`, undecoded). A failed 0x604 is refused as `unsupported:` like every failed handler.
- If the root at 47059 mismatches on the Mac, suspects in order: the 0601 rewrite (flag byte, count offset), the entry value constants (slots 3, 4, 7) and now_ms slots, the 0610 index endianness, the 0003/0004/0005 kind-10 key (scope), the 0605 count.

- 0x604 membership, first Mac run (47059 refused with 0x260a before any write): the model's `is_member` is a simplification. Static read of `Reader::is_member` 0x103394db0: a zero group id returns the caller's flag at once; the GroupRef version selects the path (version 0 = read `keys::group` 0401 first and take the current version from it, else `keys::group_def` 0402 directly); the 0402 body then drives an ordered test: a (flag, mode 2, no clauses) early false, a list of (b32, u8) items checked first as exclusion (0x103390580), a side-2 scan (0x103393240), a second item list as inclusion, a side-1 scan, a mode-1 byte that denies, and finally the clauses (88-byte in-memory items; none = admitted). This ordering is read from the instruction flow only and is NOT implemented. Implemented: ref version 0 resolves through the first u32 of 0401 (`GROUP_VERSION_OFF`, [INF]), then the 65-byte 0402 + any 0404 row of (group, version) carrying the author principal. On a refusal the failure message now carries `0x604 NOT_ELIGIBLE diag:` with the 0601 value, the member word, both groups' 0401 / 0402 values and all 0404 rows.

- 0x604 membership, second Mac run (47059 stopped at "submit group has clauses"): V41 shows the 0404 index holds every member of a group including the ones its clauses select (materialised), key `0404 | group | version | side (1) | kind (1/2) | member`. The model now reads 0401, 0402 and then the 0404 evidence row (3 x 3,700) and admits the author on a row with side `MEMBER_SIDE` = 1 and the author principal as member word (kind unchecked, [INF]); this also explains why a clause group costs only 3 reads. Clause evaluation (`clause_value`, metric / category / rater / min / max) is still NOT decoded: a clause group whose 0404 rows do not contain the author stops with a Gap whose failure message carries the 0601 value, both groups' 0401/0402 hex and all 0404 rows.
- 0x604 membership, third Mac run (V63): `is_member` now follows V63.4 (`GroupDef` codec, 0402 = 65 + 33 k + 81 c). Order: zero group id = open (0 reads); a ref version 0 reads 0401 first (one metered read [INF]); the 0402 read; exclusions (inline list, then side-2 0404 rows: present(kind 1), wallets, present per wallet); inclusions (same, side 1); mode 1 denies; clauses in order, first failure stops. 0404 key is `0404 | group | version | kind | side | member` (kind 1 principal / 2 wallet, side 1 include / 2 exclude: the V41 "side = 1 in all rows" byte is the kind). Clause metrics: 2 = 0701 `rater | CLAUSE_MATTER | 1 | member | category` (metered; matter 2 is [INF]), 3 = 0704 total (metered), 1 = `rating_cap` hook, 4 and a zero rater = Gap. Each metered read is 3,700. The Mac's 47059 submit group (0402 146 B: mode 2, one metric-2 clause, rater 2064a5ce.., min 1, max 2^53-1, ref version 0) is the unit-test fixture and costs 3 reads = 202,650. Under `-v` a refusal or a clause Gap carries the 0402 / 0401 / 0404 values and, per clause, the rater's 0701 rows on the member.

## Rule-7 ops 0x401-0x404, 0x501-0x504, 0x605, 0x607-0x60a (spec V64-V69, PR #149; `exec/{r7,polls,decisions,waves,groups}.rs`)

None of these ops is on chain yet (V58.1: only 0x606, 0x604, 0x301, 0x701, 0x103 were seen). Every order, code and byte count below is a [BIN] skeleton read of 0.29.0 (V65-V69),
not data; the executor runs them ahead of time so a first occurrence does not stop it, and **each first occurrence must be diffed on the Mac, per key, before any of it is trusted**.
`testdata/rule7_ops.json` holds the V50.1 base work and the record sizes the tests check (the spec has no machine-readable vectors for V65-V69). Shared: `exec/r7.rs`
(0501 / 0502 / 0403 / 0401 codecs, `is_manager`, `check_controller`, `resolve`, `open_wave`, the prefetch helpers `want_member` / `want_manager` and `r7::wants`).
Prefetch: every handler's keys are listed by one `want_*` function (tx_exec `bound_tx` calls `r7::wants`), and each handler's test runs the op a second time on a mini store holding
only the listed keys and asserts the same status, work and writes (`r7::th::same_on_mini`), so a missed key cannot hide as an empty read.

### Inferred constants (named in the code; replace each from the first on-chain tx)
| constant | value | why |
|---|---|---|
| `r7::ROLE_MANAGER` / `ROLE_MODERATOR` | 1 / 2 | V70.2 [BIN] (no longer inferred) |
| `r7::CREATED_IS_MS` | the 0501 / 0401 `created` word is a ms time | the real 47059 group's 0401 holds 0x1a1da652868 = 1,794,665,425,000 ms; the spec calls it "height" |
| 0501 layout | 231 bytes, V42.3 data offsets; the **decision count of V65.6 / V69.3 has no slot** in it | 227 = 1 + 33 + 4 + 5 x 36 + 8 + 1 exactly; V69.1's field list (flags, policy hash, count) does not fit the data size |
| `polls::POLL_CLOSE_KIND` | 0x0f34 | V67.1: the close item's 1102 kind is not given; 0x0f34..0x0f3b are the kinds 0.27.1 never uses |
| `polls::POLL_PREPAY` | 0 | V67.1 `Meter::prepay`: amount not given |
| `polls::BALLOT_FLAT_METER` | 3,700 | V67.2 "one flat Meter::add": amount not given |
| `polls::SNAPSHOT_MISSING` | 0x1002 d 0x80000 | V67.1 step 6 `get_present` of 0d03: code not given (it only rejects) |
| 060b layout | 125 + 4n (class E data); snapshotDay, a zero b32, minTdh, onlyPosters, a zero u8 in the 46 bytes @78; tallies @124; closed flag last | sizes and the bool at @122 are data, the mapping of body fields to those 46 bytes is inferred |
| 060c value | u32 version, u8 k, k x u8 option index | V67.2: "a version and the selection" |

### 0x607 POLL_CREATE (V67.1) and 0x608 POLL_BALLOT_SET (V67.2)
0x607 is executed (rule 7): wave open (0x1002 / 0x2501 d 0x10000), `is_manager` (0x1004 d 0x10000), `0001` meta day == snapshotDay (0x1001 d 0x80000), 0613 count > 15 (0x261a), 0d03 present,
then writes in order 060b, 0613 (u16 count + 1), the 1104 / 1102 / 1101 close item at closeTime (queue 1, objectRef the poll), prepay. RU = sig + 63,900 + 3,700 x is_manager reads + 50 x growth
(`polls::create_ru`). **Size correction:** V67.1 prices the 060b record at 227 + 4n; the class E data say the *value* is 125 + 4n including the tag (V42.4), so the record is 64 + 34 + 125 + 4n = 223 + 4n
(and a 6-byte 0613 value makes a new 0613 record 104 bytes, not 105). Mac check at the first 0x607: the 060b value length (125 + 4n), the 1102 item kind and data, the 0613 value, and the header RU.
0x608 is a handler with tests on an inferred body (pollId, selection list, priorVersion) but is **refused in `bound_tx`** (`unsupported: POLL_BALLOT_SET: the body wire is not pinned`): the wire
of `selection` / `priorVersion` is [INF] (V65.1), so the tx cannot be decoded or its txId computed. Its `tdh::as_read` needs the voter's TDH at the snapshot day (`hooks.tdh_weight`, Gap when a wallet is
missing), and a session-key voter is a Gap (which wallet's 0102 is read is not decoded). 060c is written by the first 0x608 only.

### 0x609 SETTLEMENT_REQUEST and 0x60a VOTE_RELEASE (V66.2, V66.3): RU-modelled, executed to a named Gap
Both ops are decoded (`opschema` entries from the V65.1 field list, **field order inferred**: 0x609 decisionId b32, occurrence u32, maxEntries u16; 0x60a decisionId b32, voter b32) and priced
(`decisions::settlement_ru`, `release_ru`, base 48,100 / 59,900). The handlers stop with `Gap` after their first pinned check: 0x609 after 0601 (0x1002 d 0x10000), because the write set of
`settle_step` (060a result rows, entry scores, 0604 history) is not decoded and the 0601 status / occurrence / due-time fields are not located; 0x60a after 0609 (0x1002 d 0x20000), because the
`charge_walk` constants (which two of the ten Work words), the 0609 value fields, the 0607 / 060e key orders and the release authority (V66.2: no principal-vs-voter check found) are open.
`decisions::VOTER_BUDGET_VOTER_FIRST`: 0609 is keyed (voter, decision) as the data show (V42.5), not (decision, voter) as V66.2 writes. Because of the unpinned wire, a signer that does not
recover for 0x607 / 0x609 / 0x60a is `unsupported`, not `invalid` (`tx_exec::NEW_WIRE_OPS`). Mac: at the first 0x609 / 0x60a diff the 060a / 0607 / 060e / 0609 writes, then build the handler.

### 0x605 SUBMISSION_WITHDRAW (V66.1)
Executed (`decisions::withdraw`, `entry_leave`): 0603 (0x1002 d 0x10000), author == principal (0x1004), version (0x1001 d 0x20000), active byte (0x2609), then the swap-remove of the decision's entry list
(0610 row of the index <- the last row's entry, the moved entry's 0603 index rewritten, last 0610 removed, 0605 count - 1, 0601 entry counter - 1), then 0603 inactive with version + 1. 0 new bytes, no meter:
RU = sig + 58,200 + 50 x (146 if nonce 0). Inferred: the entry **version** is the u32 @68 and the **active byte** the u8 @72 of the 0x604 entry value (slots 3 and 4), inactive = 0
(`ENTRY_INACTIVE`), and the 0601 counter `leave` changes is the entry-count dword that 0x604 increments. Not evaluated (only rejects): the result-window test 0x2601. Mac: diff the 0603 of the withdrawn
and of the moved entry, the 0610 rows, 0605 and the 0601 value.

### 0x504 MODERATION_DECIDE (V69.4): the 0506 record is written at rule 7
Executed (`waves::moderation_decide`): wave open, `is_manager` or a moderator 0403 row (one more metered read), policyVersion == the wave's version (0x1001 d 0x20000), `now + until` overflow (0x1008 d 0x40000), then per subject
0603 (0x1002), its decision must belong to the wave (0x2504), `records::write` 0506 (wave, subject) = action u8, policy version u32, subject version u32, until u64, reasonHash b32, subjectId b32 (81 bytes, record 215),
and for the removal action `entry_leave` (the 0x605 swap-remove). 0506 is first written by the first 0x504 (V45 listed it as unused until rule 8). RU = sig + 41,400 + 3,700 x reads + 50 x (215 x subjects [+ 146]).
Inferred: `MOD_ACTION_REMOVE` = 2 (no action number is in the spec), `MOD_SUBJECT_METER` = 0 (the subject loop's meter amount is not given), the moderator role number (`ROLE_MODERATOR` = 2), the
subject `version` is stored and not compared, an existing 0506 row is a `Gap`, and a removal does not touch the entry's own 0603 (V69.4 says only `entry_leave`). Mac: diff 0506 per subject (81-byte value), the action byte, the 0610 / 0603 / 0605
changes of a removal and the header RU (the subject-loop meter).

### 0x501 WAVE_CREATE, 0x502 WAVE_POLICY_REPLACE, 0x503 WAVE_CLOSE (V69.1-V69.3)
0x501 is executed (`waves::wave_create`): `check_controller` (1 read, 0x100f d 0x20000), `resolve` read / post group, `resolve_admin` (0x2401 d `field << 16`, fields 3 / 4 / 5; the admin group may not be the open group,
0x1004 d 0x50000), waveId = object_id(txId, 0, 0x501), writes 0502 (waveId, 1) (record 222), 0501 (record 329, status 1, submit / vote refs zero), 0403 manager row (179), numbers kind 8 (302 with an existing counter).
RU = sig + 53,800 + 3,700 x 4 + 50 x (222 + 329 + 179 + 302 [+ 146]). `policy_hash` is not stored (no slot in the 227-byte 0501 / 120-byte 0502 layouts); the creator of the 0403 row is the tx principal.
0x502 is executed for the **wave form** only (`wave_policy_replace`); a `decisionId` (the `lifecycle::policy_replace` path, V69.2: 0601 / 060d DecisionConfig rows) is a named `Gap`. Detail fields follow the body order, 1-based
(read 6, post 7, admin 8; 0x1001 d 0x20000). 0x503 is executed when no 0601 value names the wave: the **wave's decision count of V65.6 / V69.3 has no slot in the 227-byte 0501 layout** (V42.3 data), so a wave with any
decision is a `Gap` (the count would be 0 again after an archive, but the 0601 status byte is not located). V69.1's field list for 0501 (flags, policy hash, decision count) does not fit the data size and is not followed.
Mac: at the first 0x501, diff the 0501 value byte by byte (the five GroupRefs' slots, the `created` word as ms vs height, the status), the 0502 and 0403 values, and the kind-8 number rows; at the first 0x503 where 0x2506 could matter,
find where the count lives.

### 0x401 GROUP_CREATE, 0x402 GROUP_REPLACE, 0x403 ROLE_GRANT, 0x404 ROLE_REVOKE (V68; `exec/groups.rs`)
0x401 / 0x402 write the 0401 (46 bytes) and 0402 (V63.2) records with the codecs the real 47059 group uses: **the test reproduces that group's 0401 and 0402 byte for byte** (version 1, controller, present byte 1,
creation time in ms, visibility; the 0402 trailing u64 is the creation height, `GroupDef::enc_h`). `defHash` is the body's; **an absent `defHash` is a named `Gap`** (the chain's hash formula is not decoded). The 0404 member
edges are not written (V68.6), both ref counts are 0 and the inline lists carry the members. RU = sig + 45,700 / 53,100 + 3,700 x (1 + c2) + 50 x (148 + 167 + 33 k + 81 c) / (167 + 33 k + 81 c) [+ 146]; the counts
of a replace add a new 0402 row and rewrite 0401 at the same size. 0x402 also answers an `expectedVersion` that is not the current version with 0x1001 d 0x20000 (V68.3 names only "0402 (expected + 1) exists") [INF].
0x403 / 0x404 use `r7::is_manager`, the 0403 row `0403 | scope | member | role` and the three-field value; **not evaluated** (only reject): 0x2402 ROLE_EXCEEDS_ISSUER (the role order is open, V68.6).
0x404 lets the holder revoke its own role without reading the admin group; any other caller needs the wave's admin group (`is_member`). Mac: diff the first 0401 / 0402 against these codecs (the visibility byte, the
`created` word), the 0403 value field order and the role numbers, and for a 0x402 the old 0402 version row staying.

### V70 (spec PR #150) folded in
* `is_member` (submission.rs) already read 0401 first for a version-0 ref and 0402 only for a pinned one (V70.1); `r7::vector_tests::v70_vectors` runs the spec's three `r7.is_member_order` vectors (`testdata/rule7_v70.json`) against it (3 / 2 / 3 reads).
* 0403: key `0403 | scope | role | member` (67 B), value 48 B (version u32, grantor b32, expiresAt u64), record 179 (the two `r7.role_grant_row` vectors are byte-checked). The earlier (scope, member, role) order was wrong and is fixed.
  `is_manager`: expiresAt 0 is a manager at once, otherwise `is_member(admin)`, otherwise `now < expiresAt`; an expired grant is ignored, not deleted (`r7::manager_expiry_semantics`). WAVE_CREATE's manager row is for the controller word.
* 0401 flag bytes are constants 1 / 1 at create (V70.6): the body's `visibility` is not stored; 0x402 copies them. 0601 offsets: status @40, occurrence @292 + 8g, due time @296 + 8g, disposition @304 + 8g: 0x605 now evaluates the result window (0x2601),
  0x609 evaluates 0x2606 / 0x261b (not the schedule-flag part) before its Gap. 0x609's `settle_step` write set is known to be 060a, 0603, 0610, 0605, 0601 (+ 0614) (V70.3) but the score arithmetic and row layout are open, so it stays a Gap.
  0x60a has **no principal check** (V70.5; a vote is released only when the decision is finished / archived or the entry inactive) but the walk constants and 0609 fields are open: Gap. `polls::close` (V70.4: 0613 - 1, 060b status 2, new 060a of 63 bytes / record 169) is a queue-run step, not an op: not implemented.
* Conflict left open: V70.6 lists 0501 `to_fields` as version, three GroupRefs, u32 (policy version), u32 (decision count), status, two flag bytes, which does not match the 227-byte / five-ref layout of the imported waves (V42.3); this build keeps the data layout, so the decision count is still not readable (0x503 Gap with decisions).

### V71 (spec PR #151) folded in
* **Score and keep** (`exec/result.rs`): 0604 rows are (t, totalAfter, integralAt); `A(x) = integralAt + totalAfter x (x - t)` of the last row with t <= x (0 before the first row); Y > 0 -> `floor((A(X) - A(X - Y)) / Y)`
  (floor division, also for negatives; overflow or X < Y is `None`, an internal error), Y = 0 -> totalAfter of the last row strictly before X, else 0. `keep` is a descending top-k insert, k = winnersPerResult; a tie goes
  after the earlier entry [INF, not checked on data]. All 6 + 4 spec vectors (`testdata/rule7_v71.json`, copied unchanged) run in `result::tests::v71_vectors`.
* **060a ResultRecord** (`result::ResultRecord`): `63 + 69 n` value bytes, record `64 + 42 + 63 + 69 n`: occurrence u32, status u8 (0 counting, 1 skipped, 2 decided, 3 cancelled), pauseId u32, winners (u32 count + 69-byte
  rows: entryId b32, u8, i128 score, u64, u64, u32), outcomeHash b32, settledHeight u64, stage u8 (0 none, 1 scoring, 3 final), next u32, origin u8 (1 native, 2 legacy). `ResultRecord::poll_close` is what `polls::close` writes
  (status 2, stage 3, origin 1, empty list). Both byte vectors (empty list 169 / three rows 376) are reproduced. Byte order of the three non-score words is big-endian [INF].
* **Flag bytes renamed** (V71.3). 0401: visibility (1 public), activeFrom (u64), origin (1 native / 2 legacy; the imported fixture's last byte 2 is legacy); `group_create` writes visibility 1 and origin 1; the source of
  activeFrom is open (the tx time in ms is written). 0601: frozen / status (1 draft, 2 published, 3 ended, 4 archived) / origin / phase (1 open, 2 settling; the old "disposition"). 0501: type, status (1 open, 2 closed), origin.
  The wire offsets of the 0601 / 0501 bytes stay the data-derived ones; V71's `+0x190..` offsets are in-memory.
* **0501 layout, the open conflict, now resolved by hypothesis**: V71.3 names the wave's in-memory words (three GroupRefs, u32 policyVersion `+0xc8` = 1 at create, u32 decisionCount `+0xcc` = 0, type / status / origin).
  The 227-byte wire layout keeps its size: `Wave` now has `policy_version` (@150), `decision_count` (@154) and a 64-byte zero `tail` where the guessed submit / vote refs used to be (those were always zero from 0x501 and
  V69.1 resolves only three refs). 0x502 / 0x504 compare against the policy version, 0x502 bumps both versions, **0x503 refuses a non-zero decision count with 0x2506 (detail 0 [INF])** and keeps a `Gap` when a 0601 value
  names the wave while the count reads 0 (then the slot hypothesis is wrong for that record). **Unconfirmed on a real record: Mac, at the first 0x501 compare bytes 150..158 of the 0501 value and the position of
  the status / origin bytes.**
* **fixed_items** (`result::fixed_items`, V71.4): DecisionConfig item n counted from `kind` = 0; with entries {1, 25}, draft without entries {22}, published or later without entries {14, 15, 16, 17, 22}; the three vectors
  run. It is not called by any executed op yet (0x610 / 0x611 / 0x502-with-decisionId are not in this branch's scope, so item replacement is not evaluated).
* **0612 vote scan start** (V71.5): at the day roll `scan::start` writes 0612 = (voters, scanDay = D, scanMatter = 1, scanNext = voters, finishedDay unchanged) (17 value bytes) when the waves import is completed, the
  Meta second u32 is >= D, D > finishedDay and scanMatter == 0. **Implemented by the day-roll hook (see "Day roll" below)**: `day_roll::vote_scan_gate` runs the three `r7.scan_gate` vectors and writes the row in the commit after the kind-1 apply; the identity of the Meta word
  ([INF]: the applied day) and the `scan::run` step transitions stay open there.
* **0609 key order**: V71 does not touch it; the data-derived (voter, decision) order stays against V66.2's (decision, voter) (`VOTER_BUDGET_VOTER_FIRST`). 060b layout and 0613 size: no V71 correction (V70.4's u16 count and
  status 2 at close are already used).
* **Still gapped**: 0x609 (`settle_step`: outcomeHash, per-entry Work word, which config words are score X / Y, tie order, pauses::opening layout, the 0x1009 stop limit), 0x60a (walk constants, 0609 fields), 0x502 with a
  decisionId, the 0x608 wire (tx refused as unsupported), poll-close queue kind / prepay placeholders, 0x605 entry offsets, `outcome_hash`.

## Day roll (rule 7: `src/day_roll.rs`, hooked into `state_predict::sys_items`; spec V39.3, V40, V53, V54, V71.5)

The forward executor had no hook for what a chain day does besides the settlement walk and the roster scan, so the first roll past the Mac snapshot (**day 20789: kind-1 apply expected at blocks 49,177..49,203,
slot 53,280, day = 20770 + (slot + 1440) / 2880**) would have stopped as an unexplained root mismatch. Now it either executes the passes or stops with `unsupported: day roll [name]: <what is needed>`.
Everything runs on the overlay of the block (`Ov`), identically with and without `--no-borrowed` (no commit input is used).

**Order of one system call** (`sys_items`): grants / Rejoin, settlement walk, binding scan `010d`, **day roll (rating scan + reduction, then vote scan)**, roster scan `0c16` (its pace takes what is left: 46377 shows the floor of one
candidate), `attest::clean`, import. The roll is entered with `used = walk + binding scan` and returns what it spent; `scan_pass` and `tdh_clean` get it added. A block without a pending roll spends 0 and writes nothing
(`pending` = a scan or job under way, or the applied day above a `finishedDay`), so every archived block (all rule 5/6, and rule-7 blocks outside a roll) is untouched. The hook is off before slot 50,400.

### What is executed
1. **Trigger.** The kind-1 apply of day D is `tdh_items` (0001, 0d03, 0d08, 0d09, deletes), as before. The system steps of that block still see the old applied day (`prior`), so the passes start in the **next** block, as the real
   chain does (apply 46363, scans from 46364). Start tests: rating scan `scanMatter == 0 && applied > finishedDay && 010d idle for the applied day`; vote scan `day_roll::vote_scan_gate` (V72.8 [BIN], corrects V71.5) = waves import completed
   (`050b` doneHeight != 0) && `010d.doneDay >= applied day` && applied > `0612.finishedDay` && scanMatter == 0 (the `r7.scan_gate2` vectors of `testdata/rule7_v72.json` are asserted), so the vote scan waits for the binding scan of the day.
2. **0708 rating scan** (25-byte value: raters1, raters2, scanDay, scanMatter, scanNext, finishedDay). Start writes (scanDay = D, scanMatter = 1, scanNext = raters1). Per step: rater = `0707[matter, next - 1]`, price
   `14,100 + 3,700 x wallets(rater)` (`rule7_meter`), the first step of a call is always taken (one step per commit while the walk spends the budget: 868 -> 855 over 46364..46376), later steps only while `used + price <= 2,000,000`.
   `scanNext == 0`: matter 1 -> 2 (`scanNext := raters2`), 2 -> 3 (`scanNext := 070a[3]`), 3 -> end: `0708 := (scanDay 0, scanMatter 0, scanNext 0, finishedDay := scanDay)` (V40.4).
   A rater with `cap < 0703.spent` (matters 1 and 2) gets the **0709 job** (57 bytes: rater, matter, next = `0703.count`, num = low u64 of the cap, den = spent) and the loop goes on into the reduction.
3. **0709 reduction** (`reduce_one`, V39.3): one rating per step at 40,500 (49 per full block, 15,500 left: asserted), idx = next - 1, `v' = sign(v) floor(|v| num / den)`; `v' != 0` rewrites 0701, 0704 (both keys at matter 1) and
   `0703.spent`; `v' = 0` is `lists::remove` (swap with the last 0706 slot, 0701.index / 0702 / 0704 fix-ups, `0703.count`; at count 0 the rater leaves the 0707 list with the swap and the `0708` counter falls). `next - 1 == 0` deletes 0709.
   The real 46377 -> 46378 job (next 71 -> 22) is reproduced (`real_0709_job_of_46377_...`).
4. **0612 vote scan** (21-byte value: voters, scanDay, scanMatter, scanNext, finishedDay). Start (V71.5) writes `(voters, D, 1, voters, old finishedDay)`; one voter per step at `14,100 + 3,700 k`, **its own first step is always taken**
   (V54.3 b: one voter after a 49-step reduction block), later steps while they fit; a step that finds `scanNext == 0` is the closing step and writes `(voters, 0, 0, 0, finishedDay := scanDay)` (46453 = 71 voters + the closing step = 72 steps; the closing step is priced like a step [INF]). All adjacent-commit pairs of the 75 real rows of `0612` (46364..46522,
   `testdata/rule7_0612_46364_tip.tsv`, plus the V72 `r7.scan_steps` vectors) are reproduced. A running `0611` job holds the scan (as 0709 holds the rating scan: 19 of the
   36 full-reduction commits show no 0612 change).
5. **TDH weights of the applied day.** Tables stay keyed by the applied day (`TdhTables`). Rule 7 adds three stops that replace silent fallbacks: (a) the apply block of a day without a table (`execute.rs`, `no data:` with the file names),
   (b) a pending roll whose applied day has no table (`day_roll [tdh-weights]`), (c) a grant or Rejoin in a block whose applied day has no table (before this change `grants` / `rejoin` kept the old weight). The Rejoin rule itself is
   unchanged (`predict_sys::rejoin`: removed account, `authDay`, number = 0c16 count + 1, weight and `weightDay` of the applied day, V11.7; 46671 reproduces weight 1,233 with the day-20788 table).
6. **Consolidation / binding scan** `010d` is the existing `bind_scan`; the roll only reads it (idle for the applied day).

### Inferred constants (named in `day_roll.rs`, each to be replaced by the first on-chain observation)
| name | value | why |
|---|---|---|
| `VOTE_SCAN_K` | 1 (17,800 per voter) | V54.5: the `scan::unit_price` branch is open; V54.3 b uses 17,800 |
| `MATTER3_HAS_JOBS` | false | V40.4: no 0709 job was ever for matter 3; its price is taken as the rating step price (rater's wallets) |
| matter 2 -> 3 count `070a[3]` | `scanNext := 070a[3]` | V40.4 / V41: 0708 has no raters3 word |
| `ROLL_BEFORE_ROSTER_SCAN` | true | now [BIN] (V74.5), no longer inferred: see the block order below |
| `RUN_QUEUE_TAKES_FIRST_ON_ZERO_BUDGET` | true | V74.5 open: does `items::run_queue` (last system step) take its first item with 0 budget left? true = the apply lands in its block; `--guess roll-apply-slips` = refuses, the apply slips one block |
| `VOTE_JOB_TRIGGER_DECODED` | false | V74.2c [INF]: a voter gets a `0611` job when its live vote weight (0609 f0) is above its budget (TDH cap of the applied day scaled by the credit rule); predicate and the `___divti3` limit are undecoded, so the vote step stops with `vote-job` |
| (decoded, no longer a constant) | | `reduce_one` / `lists::remove` never touch `updatedHeight` (V74.4 [BIN]); `cap::cap` with no leaf is `Ok(0)`, the 2^59 clamp is `check_5` only (V74.1 [BIN]) |
| 0612 `voters` | the stored word | the start copies it; the vote handler that grows it (164 at 46522) is not part of the roll |
| "second u32" of `scan::start` | `010d.doneDay` (A = the 0001 day) | V72.8 [BIN], no longer inferred |
| waves import complete | `050b` doneHeight != 0 | 0115 shape, V37 / V53.5 |

### Named Gaps (executor stops; each is `unsupported: day roll [name]: ...`)
| name | stops when | what is needed (the spec question) |
|---|---|---|
| `tdh-weights` | a roll is pending / a grant or Rejoin comes and the applied day has no table | **`spec/data/tdh-account-weights-all-20789.json`** (or `tdh-account-weights-20789.json`): `{day: 20789, total_tdh, weights: {address: identity_final}}` from `tools/tdh_derive_days.py --write-data 20789` over the public Ethereum logs to the day-20789 cutoff (`eth-boundaries-20789-20789.json` and the other 20789 inputs). The 20788 table is not a substitute (applied day 20789 is priced by its own table) |
| `wallet-leaves` | the first rating-scan step (the rater's `cap::cap`) | **`spec/data/tdh-wallet-leaves-20789.json`**: `{day, leaves: [{wallet, cid, identity_final, wallet_final, n_wallets}]}`, the 72-byte leaves under `wallet_root` of cycle-20789. Question for the spec thread: write that file from the derivation (the weights file holds only `identity_final` per wallet). `day_roll::WalletLeaves::cap` is `cap_wallets_on` (OPS-HANDLERS 12.1: > 16 wallets add `wallet_final`; else per identity `min(A, A x M / B)`, M = identity_final of the first leaf, [INF] name) and is unit-tested, but never checked against a real 0709 `num`: please also give the 20788 leaves so the executor can be tested against the real jobs of 46377..46452 (`derived-0709-46377-tip.run10.tsv`: next, num, den) |
| (`cap-none` removed) | V74.1 [BIN]: no leaf = `Ok(0)`: a rater with spent > 0 gets a job with num 0 (every rating reduced away); `cap-overflow` stops only if a cap exceeds u64 | |
| `vote-job` | the first vote-scan step that reaches a voter | the 0611 predicate and the `___divti3` per-vote limit (V74.2c open). Priced and tested already (`vote_item_price`): unchanged 22,700 (w3 + w7) / shrunk 34,600 (w3 + w6: put 0607, `entry::change` + 0603 put, 0609 lowered by abs(old) - abs(new), put 0611) / removed 42,000 (w3 + w8: `votes::remove`, ...); a finished job removes 0611 |
| `vote-job-step` | a `0611` job exists | the choice of the item outcome needs the same limit, and the 0607 / 0603 / 0609 / 060e rows of the voter's votes; the prices are known, the write sets are not coded |
| `0707-absent`, `rater-principal`, `0703-absent`, `0709-next`, `0708-layout`, `0612-layout`, `0709-layout`, `050b-absent`, `0708-absent`, `reduce_one` | the state does not have the shape the spec gives | a state defect, not a spec question |

`--guess roll-no-jobs` (diagnostic only, off by default) skips the two job decisions (`wallet-leaves` / `vote-job`): the scans then walk the whole list with their real prices and open no job, so the cursors, prices and the start / end rows
can be compared with the Mac commit by commit; the first rater over its cap on the real chain makes the root differ (on day 20788 that was nearly every commit with a 0709 write).

### Open spec questions (for the spec thread; V74 closed the order, cap-none, the clamp, updatedHeight and the 0612 source)
1. Which table / leaves files will exist for day 20789 and when (the apply is at 49,177..49,203; the table is needed at the apply block, the leaves one block later).
2. (closed by V74.4) `reduce_one` / `lists::remove` do not write `updatedHeight`.
3. (closed by V74.5) order: `attest::clean` runs before `run_queue`; rating scan, grant_scan, vote scan, hook, roster scan precede them. Open: what the step-9 hook does.
4. (closed by V74.1) the 2^59 clamp is `check_5` only; the scan uses the raw cap.
5. (V72.8, V74.3 closed) 0612 `voters` comes from `budget_create` / `leave_list`; absent = 0. Still open: the 0611 predicate and the `___divti3` limit of `scan::step`.
6. What `scan::reducing` / `merging` / `vote::reducing` refuse while a scan runs (0x2705, 0x261c): `rating_set` stops with a Gap on an open 0709 job, `vote_set` / `vote_release` do not evaluate it.
7. Does `items::run_queue` take its first item with a zero budget left (the day-20789 apply after a full 0709 reduction block)? Switch `RUN_QUEUE_TAKES_FIRST_ON_ZERO_BUDGET`.

### What the Mac should print and check when block ~49,177 is reached
Run from the 46,635 snapshot (or any later one) with the export through at least 49,230: `meme-node execute --data <spec/data + export> --snapshot <snap> --state-dir <new dir> --from <snap height> --to 49230 -v` (add `--guess roll-no-jobs` for the diagnostic walk).
* Before the apply the run stays green block by block (`ok`) with no `[day-roll]` line.
* **Apply block (49,177..49,203):** if the run stops with `no data: TDH weights of day 20789` the table above is missing (named, by design); with the table it matches and prints no `[day-roll]` line (the passes start one block later). Check the kind-1 item in `derived_item_checks` and `0001` = 20789.
* **Apply + 1:** `[day-roll] block H: rating scan 0708 starts for day 20789: raters1 .. raters2 ..` and (if the waves import is complete and 010d idle) `vote scan 0612 starts for day 20789: voters 16x`, then either
  `unsupported: day roll [wallet-leaves]: ...` (default) or, with `--guess roll-no-jobs`, `[day-roll] block H: applied day 20789, scan steps n, reduce steps 0, vote steps m, compute c (walk + bindings w)`.
  Compare per commit with the Mac: `0708.scanNext` falls by `scan steps` (1 per commit while the walk runs), `0612.scanNext` by `vote steps`, the written `0612` = (voters, 20789, 1, voters - steps, 20788).
  If `0612` does not appear in that commit, the gate differs: say which of `050b` doneHeight, `010d` idle, `0612.finishedDay` (20788) is not as assumed.
* **Walk finish (49,191..49,217, `0911` twice):** the line shows the roll's compute in that block; `0c16.next` should fall by exactly 1 per commit (the floor) while the roll spends the budget, and by more only when the roll leaves 20,000+ (the only X signal, V43).
* **If a root differs:** the diagnosis lists the first differing write against the Mac commit (`writes_equal`), `0708`, `0709`, `0612`, `0611`, `0c16` first. Candidates in order: a 0709 job the diagnostic walk did not open; the order constant `ROLL_BEFORE_ROSTER_SCAN`; `VOTE_SCAN_K`; a vote job (`0611`).

### Tests
`day_roll::tests` (20 tests: day arithmetic against `consensus::model::day_of_slot`, record sizes 25 / 21 / 57, the three V71 `r7.scan_gate` vectors from `testdata/rule7_v71.json`, 8 `reduce_value` vectors in `testdata/rule7_roll.json`,
49-step block and 15,500 left, the real 46377 -> 46378 job, the 75 real 0612 rows, 0709 removal with swap, matter 3, the cap formula, the named stops with their file names) and `tests/day_roll_hook.rs` (4 tests through `predict_tx`: the stops arrive as `unsupported:`, the Rejoin guard, the `roll-no-jobs` run, a rule-6 slot is untouched).

### V72 (spec PR #152) folded into the roll
* Gate and closing step as above. `0911`: V72.9 says every commit has one put (`0911[day of the block]`, existing code) and the walk's finish adds one delete of `0911[settled day]` (existing `predict_settle`, which deletes `0911[d_t]`). For day 20789 the finish commit therefore holds `put 0911[20789]` and `del 0911[20788]` [INF, V72.9]; nothing new is needed in the roll, the Mac should confirm both keys in the finishing commit (49,191..49,217).
* Not roll-relevant here (all in the 0x609 / `settle_step` Gap, unchanged): outcomeHash = the config's `outcome_template_hash` (V72.1), score X = nextResultTime / Y = time_lock, keep tie key, 060a header `060a0001` and three shapes (a 060a written by `result.rs` still uses stage 3 for a fresh pass; V72.5 says fresh = status 0 / stage 1), Work word per entry 12,600 and 18,500 once [INF, V72.7]. The per-voter arithmetic of `scan::step` and the 0611 fields stay the `vote-job` / `vote-job-step` gaps.

### V72 (spec PR #152) folded in (`exec/result.rs`, vectors `testdata/rule7_v72.json`, 23 copied unchanged; the 22 non-replay ones run in `result::tests::v72_vectors`)
* outcomeHash: `settle_step` copies Decision `+0xa8` (config `outcome_template_hash`) into the 060a; only `polls::close` hashes (`settle_decided`).
* Score window: X = Decision `+0x108` (nextResultTime), Y = `+0xa0` (time_lock) (`settle_xy`); the live leaderboard clamps X to `min(X, now)` for kind 1, first_result != 0, status 2 (`leaderboard_xy`).
* keep order: all descending on (score, Entry `+0x88` = Winner `w64a`, `+0x90` = `w64b`, `+0xc4` = `w32`, entryId bytes); imported entries (words 0) sort by larger entryId (`keep_winner`; it counts the rows with a larger
  key like the spec tool, which is the same as a sorted insert for a sorted list). The old `keep` (ties after) is superseded.
* 060a: header `060a0001`; shapes `settle_counting` (status 0 / stage 1), `settle_skipped` (1 / 3 + pauseId, settledHeight = time), `settle_decided` (2 / 3, rows, hash); stage 2 is never written (API prints `unknown`); status 3 has no
  writer. The three vectors are byte-exact (63 / 63 / 201 bytes).
* `pauses_opening`: rows (from, until, pauseId), walked from the last index; until != 0 && until < X removes, from > X skips, else open (window ending at X is open); smallest open id. Kept order follows the vector (original
  order); the on-chain swap-remove order is [INF]. Return layout +4 opened, +8 pauseId, +0xc livePauses before.
* Work word = number of 0604 reads `score` made, max over the entries is `settle_step`'s return (+0xc); per entry 12,600 and once 18,500 at table 2 [INF]. Not modelled: the executor charges no step cost yet.
* 0612 (V72.8, corrects V71.5): start iff import completed, votes_may_start, `010d.doneDay >= Meta day`, `Meta day > finishedDay`, scanMatter 0 -> (voters, A, 1, voters, finishedDay); steps lower scanNext by 1, a step at 0
  finishes with (voters, 0, 0, 0, scanDay) (`scan_may_start`, `scan_after_steps`, 7 vectors incl. the committed 0612 rows). Not wired: no daily-roll hook in this branch (the day-roll PR owns it).
* **0x609 stays a Gap**, now with the exact remainder: `schedule_step` (`series::next_time`: new occurrence / due time or status 3) is undecoded, and the in-memory config offsets used above are not mapped to the 0601 wire
  layout (351 + 8g); the per-call entry cap and the `Work` argument are open. **0x60a**: V72 does not touch the vote walk (0607 / 060e removals, charge_walk constants, 0609 fields): still a Gap. Day-20789 0911: one put per
  commit and a delete of 0911[20788] in the walk's finishing commit (roll executor).

### V73 (spec PR #153) folded in (`testdata/rule7_v73.json`, 31 vectors copied; 30 run in `exec/v73.rs`, the replay entry is the spec tool's)
* **0501 is 231 bytes and the earlier hypothesis is replaced** (V73.7, `r7::Wave`): version u32 @4, controller b32 @8 [INF: zero = none], type @40, status @41 (1 open, 2 closed), read / post / admin GroupRefs @42 / @78 / @114,
  **policyVersion @150, policy hash b32 @154..186, metadataCid (u32 length + data) @186, decisionCount @226, origin @230**. Three GroupRefs only (the five-ref reading and the 64-byte tail are gone); no `created` word.
  The cid is the body's `metadataCid` (36 bytes gives the 231 / 329 sizes). 0x503's 0x2506 reads @226; 0x502 / 0x504 compare policyVersion @150. **The policy hash formula is not decoded: zeros are written
  (`POLICY_HASH_STUB`) and a note is recorded** by 0x501 / 0x502, so those 0501 values differ from the chain until the hash is decoded (Mac: diff bytes 154..186 of the first 0501).
* **0x607 close item** (V73.8): kind **0x0f37**, due = closeTime, objectRef = pollId, data = closeTime BE u64 (item record 141), `Meter::prepay(169)` = 8,450 RU added to the work (`POLL_PREPAY`). The 060b last byte is the
  poll **status** (1 open, 2 closed), not a closed flag.
* **0x608 is unblocked** (V73.6; schema entry `PollBallotSet`: pollId b32, selection u32 bitmask, priorVersion u32, voter address; 60 bytes; the voter's EIP-712 type is taken as `address` [INF]): order 060b (0x1002), closed or
  `now >= closeTime` (0x2617) BEFORE the binding, 0102 of the body's voter address with identity word == principal (0x2111 d 0x40000), TDH vs minTdh (0x2619; `hooks.tdh_weight`, a missing value is a Gap when minTdh > 0, the
  forward executor does not fill it yet), onlyPosters: flat 3,700 then `is_member(post)` else `is_manager` else 0x260a, 060c checks (0x1001 d 0x30000, 0x2618 range / popcount, 0x100c), tallies by bit, put 060b then put 060c
  = (selection, stored version + 1) (12 bytes). **A first ballot is a named Gap**: it must bump the poll's voter counter (u32) and the 060b layout (125 + 4 n) has no located slot for it (`POLL_VOTER_COUNTER_OFF`); changes of
  an existing ballot execute. The bound_tx refusal is removed and 0x608 joins `NEW_WIRE_OPS` and the prefetch (`want_ballot`).
* **settle charges** (V73.3 corrects V72.7): `settle_limits(n)` = (n, 52 n + 4,000, 64 n + 5,000); `settle_charge` = n x livePauses + 196,400 per entry + 241,800 at the end of the pass (at n 3,700). **0x1009**: `Meter` total =
  work + base + (envelope + written) x price, saturating, exhausted when total > limit; the limit is the tx's maxWork [INF: `METER_LIMIT_IS_TX_MAX_WORK`], which the executor's RU > max_work test already models.
* **0x60a constants** (V73.4 / V73.5): walk from the last vote, `steps = min(count, 256)`, charge = examined x 7,900 + released x 12,600 (`Work::of` words w0, w1, `work_words`); 0609 = key `voter | decision`, 36 bytes
  (u64, u32, u64, u32, u64), `budget_store`: f1 != 0 put, else remove (leave_list first when f3 != u32 max) (`VoterBudget`). The vote removal itself (0607 / 060e keys, weights, the keep test's entry byte) is not decoded.
* **Still gapped**: 0x609 (`series::next_time` / schedule_step, mapping of the in-memory config offsets to the 0601 wire layout, per-call entry cap), 0x60a removal, 0x608 first ballot (voter counter slot) and TDH
  hook filling, 0x502 with a decisionId, the policy hash, the 0612 / 0911 roll items (day-roll PR).

### V74 (spec PR #154) folded into the roll (`testdata/rule7_v74.json`, 14 vectors; 13 run in `day_roll::tests::v74_vectors_...`, the 14th is the spec tool's replay command)
* **Block order [BIN, corrects V44.2 / V47.6]** (`day_roll::block_order`, tested against the three `r7.block_order` vectors): 1 lapse sweep, 2 settle walk, 3 faults, 4 `010d` bindings, 5 merge, 6 rating scan (0708 / 0709), 7 grant_scan, 8 vote_scan (0612 / 0611), 9 hook, 10 roster scan (`0c16`), 11 `attest::clean`, 12 `run_queue` (the daily apply), 13 imports. `sys_items` runs walk, bindings, `day_roll::run` (rating + reduction, then vote scan), roster scan, `tdh_clean`, then the apply check, then the import: the same order (the apply's own writes are computed up front but every scan reads the prior `0001`, so none of them sees the new day). Hence **the apply block writes no new-day `010d`, `0708`, `0612` or `0910` entry; they start in the next block** (the unit test `the_executor_order_is_the_rule_7_block_order_...`; the state-level case is `day_20789_start_then_scan_needs_the_wallet_leaves`). The step-9 hook is not decoded (V74 open).
* **`cap::cap`** is `Ok(0)` with no bound wallet that has a leaf (the `cap-none` gap is gone); the table of the applied day must still be loaded (`wallet-leaves`). No 2^59 clamp in the scan (`check5_clamp` is `check_5` only; `cap_of` takes one value per cluster).
* **0611 item prices**: `vote_new` / `vote_item` / `vote_item_price` = 22,700 / 34,600 / 42,000; the trigger and the limit arithmetic stay open (`VOTE_JOB_TRIGGER_DECODED = false`), so no vote step is executed without `--guess roll-no-jobs`.
* **`reduce_one` keeps `updatedHeight`** (rating reduced and rating moved by the swap-remove; test `reduce_one_never_touches_updated_height`).
* **0612 absent = 0 voters** (start writes `(0, A, 1, 0, 0)`, the next step closes it as `(0, 0, 0, 0, A)`; test `absent_0612_is_zero_voters_start_then_close`). Voters come from `budget_create` (`060f[voters]`, `voters + 1`) and `leave_list` (swap-remove); a scan covers only the voters present when it starts (`voter_add`, `voter_leave`, `vote_scan_start_row`, vectors `r7.voter_list`).
* **run_queue switch at the day-20789 apply.** `run_queue` is last and takes what is left of the block's 2,000,000 (15,500 in a block still reducing 0709: 49 x 40,500 = 1,984,500). The binary does not say whether it takes its first item on a zero budget. `RUN_QUEUE_TAKES_FIRST_ON_ZERO_BUDGET = true` (default, no slip) keeps the apply in its block; `--guess roll-apply-slips` models the refusal: only when nothing is left after `attest::clean` the apply's writes (`0001`, `0d03`, `0d08`, `0d09` and the day-2 deletes) are dropped from that block. Each block with an apply prints `[day-roll] block H: daily apply (run_queue) with N compute left after attest::clean; first item on zero budget: taken|refused`.
  * **How the Mac tells which happened:** in the real commit of the expected apply block (49,177..49,203) look at the `0001` put. Present with the new day 20789, in the block the executor predicted: the default was right (also if the printed N was 0: the zero-budget item was taken). `0001` still 20788 in that block, and the put arrives one block later (the first `0708` start for day 20789, the new-day `010d` and `0612` rows then move one block later too): the apply slipped; rerun with `--guess roll-apply-slips` and set the constant. If N was > 0 and the apply still slipped, the open question is a per-item price, not the zero-budget rule: send N and the block heights.

### V75 (spec PR #155) folded in (`exec/series.rs`, vectors `testdata/rule7_v75.json` (37) and the corrected `rule7_v72.json`)
* **series::next_time / schedule_step** (`series::next_time`, `View::schedule_step`): the V75.1 algorithm in 128-bit arithmetic (13 vectors, 3 schedule_step, 3 open); None sets status 3 and endedHeight (+347 + s) := the block height,
  Some rewrites the occurrence (+292 + s) and the due time (+296 + s); archived only sets phase := 1; time_lock is not an input. `open_times` is the 0x260f / due := first_result rule (the 0x611 open op is not in this branch).
* **0601 layout** (V75.2): the value is `355 + 8 g` including the 4-byte header (387 + 8 g with a creditor); the spec's "351 + 8 g" was the field bytes. The existing offsets (status 40, frozen 41, config 115, occurrence 292 + s,
  entryCount 305 + s) are unchanged and checked by `r7.decision_layout`; the config table (`CFG_*`, `View`) maps time_lock, outcome_template_hash, winners_per_result, rolling, schedule_end, first_result to wire offsets
  (the gap count is read from the config at value offset 216, so a creditor's 32 bytes are told apart from four gap slots). `r7.config_wire` (3) pins the table.
* **0x609 now executes the paths that do not score entries**: checks (decisionId zero 0x10d d 0x10000, maxEntries outside 1..1,024 0x109 d 0x30000, then the V66.3 gates), 060a keyed `decisionId | due u64 BE` (a record whose
  stage != 1 is an internal error), the `n x livePauses` charge, `pauses::opening` at X with swap-remove of expired 0614 rows (rows rewritten / deleted, livePauses decremented), and then either the **skipped** record (pause open) or,
  for a decision with **no entries**, the end charge 64 n + 5,000 and the **decided** record (hash = config outcome_template_hash), each followed by `schedule_step` and the put of 0601. settledHeight is written as the block time
  in ms (`SETTLED_TIME_IS_MS` [INF]); the skipped path charges no end charge [INF]; 0601's phase byte is not touched outside archived. The write order is (0614 changes), 060a, 0601.
* **Still gapped for 0x609: a decision with entries.** The pass loop (score X / Y, keep, `next` advancing per V75.3 with the body's maxEntries as the per-call cap, decided at next == entryCount) is decoded in `exec::result`
  and its vectors run, but the Entry's 0604 row-range slot (+0xc8), where the final score lands in 0603, which entries `entry::leave` and the 0605 / 0610 effects, and the partial-pass 060a with `next` are not located.
* **0x60a is unchanged by V75** (vote removal still undecoded). **Group activeFrom** (V75.4): create already wrote the block time in ms; `group_replace` now re-stamps it. **pauses_opening** is a swap-remove (the V72 vectors were
  regenerated by the spec and pass: kept ids [9, 4], and [4, 2, 3] for the fourth).
* Spec main also carries V76 (policy_hash, 0x60a vote removal, poll counter, 0x608 wallet type, maxWork limit): not folded here.

### V76 (spec PR #156) folded in (`exec/v76.rs`, vectors `testdata/rule7_v76.json`)
Supersedes these earlier statements: the 0x608 first-ballot Gap and `voter` field, the 125 + 4 n poll layout, and the `POLICY_HASH_STUB` note.
* **policy_hash** (V76.1): `r7::policy_hash(value_0502)` = `hash::k(value[4..])` (the 0502 value without its header). `POLICY_HASH_STUB` is gone; 0x501 / 0x502 write the real hash at 0501 offset 154..186. The
  0502 value's trailing word is the **block height** (`policy_value(.., ex.ctx.height)`), not the time.
* **0x60a vote removal** (V76.2, `vote_release_cap`): walk from the last vote (steps = min(count, 256)); for each vote the 0607 row and its 060e index slot are deleted / swapped (put_060e, put_0607_index, del_060e, del_0607 order
  as in the vectors), the entry's active byte decides keep (the V73.4 keep test is corrected: it reads **Entry field 7**, offset `109 + len(cid)` = the 0604 index offset - 69, `entry_off_active`), charge = examined x 7,900 + released
  x 12,600. The budget is put when f1 != 0, else removed after `leave_list(slot)` (swap-remove in the 060f list, `scanNext = min(n - 1, scanNext)`, the moved voter's 0609 f3 rewritten). `r7.release_walk` (cap overridden through
  `run::apply_with`) and `r7.leave` run the vectors. **[INF]** the 060f list key is `060f | slot u32 BE` (`voter_at_key`); the spec names the value (voter, decision) but not the key.
* **0x607 / 060b** (V76.3): the poll value is `133 + 4 n` (`POLL_OFF_*`); the voter counter is the u32 at offset **124**; 0x607 creates it as 0 and a first ballot adds 1 (the Gap is removed).
* **0x608** (V76.4): the body carries `wallet` (address, the EIP-712 type) instead of `voter`; binding is 0102 of `wallet` against the principal (0x2111 d 0x40000). `tdh_held` is a node-local hook (`Hooks.tdh_held`); the
  0x2619 refusal is `minTdh > 0 && !tdh_held` (a hook that is not filled is a Gap only when minTdh > 0). Vector `ballot_type` gates asserted.
* **maxWork limit** (V76.5): the executor's `ru > ctx.max_work` -> 0x1009 is the limit (`METER_LIMIT_IS_TX_MAX_WORK`, confirmed in intent). **Open [INF]**: a pre-handler check against `work::admission_bound_stored`
  is not modelled; the bound is kept as the named open constant.
* **Still gapped**: 0x609 with entries (0604 row-range slot +0xc8, final-score write into 0603, the `entry::leave` set, the partial-pass 060a with `next`); `vote::reducing` 0x261c; the 060f slot key (inferred);
  the admission bound; 0x502 with a decisionId; the 0612 / 0911 roll items (day-roll PR #130).

### V75 / V76 merged into the roll branch
* `exec::decisions::leave_list` (V76.2, on `Exec`) is the real voter swap-remove: 060f row moves, the moved voter's 0609 f3 becomes the slot, `voters := n - 1`, `scanNext := min(n - 1, scanNext)`. The roll runs on `Ov`, not `Exec`, and never adds or removes voters (it only walks the existing list), so `day_roll::voter_leave` / `voter_add` stay pure mirrors for the vectors; `voter_leave` now also clamps `next` like V76.2. Nothing else the roll uses (0708/0709/0612/0611 codecs, prices, order) changed in V75/V76.

## PROFILE_REPLACE (0x102), block 47396 (spec OPS-HANDLERS-1xx 5, V36.5, V50.2)

- `0x102` of a principal-bound tx (wallet, or a session key whose capability lists the op) runs `exec/h1xx.rs::profile_replace` through `exec::run::apply`. It reads `0104 || principal` (prefetched in `tx_exec::bound_tx`'s `want` list) and writes `0104` (+ the envelope `0202`, the fee `0901` pair and the fee-share records). No numbers, no Meter charge, no queue item. RU = sigWork + 37,300 + 12 x len(`0109`) + 50 x (146 if nonce 0 + `0104` growth).
- **Absent `0104` = version 0, empty doc [INF].** The first replace on chain at rule 7 (47396: principal e3b9e55e.., wallet b4d00daa.., nonce 0) carries `expectedVersion` 0, while a natively created principal with an empty `profileDocCid` has no `0104` row. The header RU 142,300 = 90,000 + 37,300 + 50 x (146 + 154) fixes the write as a fresh 154-byte row (64 + 34 key + 56 value: version u32, docCid u32 len + 36, updatedHeight u64), and the results root (one leaf: code 0, fee 2,763,200,000,000,000) confirms success. The older blocks 45091 / 45113 replaced an imported version-1 profile (no growth: 134,600). `updatedHeight` = the block height and version after = 1 are confirmed by spec V77 and the Mac match at 47396.
- Refusals (0x1001 stale, 0x100c no change, 0x1005 out of scope) stay `unsupported:` like every failed handler (no failure leaf seen on chain).
- Test: `tests/profile_exec.rs` runs the real 47396 tx through `execute_txs_with` (txId 78aa2ddb.., RU, fee, results leaf and root 5a0f893c.. equal the header; write set `0104 0202 0901 x2`).

## Transfers to a bound recipient, bare IDENTITY_CREATE / DELEGATION ops, and the first failure leaf (blocks 47814..49286)

Everything here is checked against the real txs and headers of `bodies-39200-49298.txt.gz` / `headers-39200-49298.txt` (data/chain-exports 1e938fc); unit tests in `tx_exec::tests` (no snapshot needed).

**0x901 to a recipient address bound to a principal (47814).** Corrected by the Mac diff of 6496b48: the first reading (credit to the principal's `0901 01`) was wrong. The real commit credits the bound
address's own kind-2 row (`0901 02 a5dce742.. asset` = 273,674,770,680,521,919,155,749 after) and writes no kind-1 row. This is the original bare path (`from_address` reads no `0102`, 0.27.1 skeleton), so
the executor simply no longer refuses it: kind-2 credit; an existing row means no number and no new bytes (RU 145,300 = 90,000 + 55,300), a bound address with no kind-2 row would be a new recipient (new row + number,
+22,650, RU 167,950). Unit test: the real 47814 tx, results root `5c0d8781...`, 7-key write set, no kind-1 write. The bound principal plays no role in a bare transfer's credit.

**Bare wallet ops 0x101, 0x120, 0x121 and principal-bound 0x120** go through `bound_tx` (`BARE_OPS`): principal 0 (`actor_tag` 0), no binding or `0101` check, nonce `0202 || 0 || keyId || lane`,
the 90-byte `0904` marker when the signer has none, fee class 1 (0x101) / 2 (others) = signer's kind 2 (V52.2), `want` lists in the same style as the other ops (0x101: `0101`/`0102`/`0114`/handle row/kind-1 and kind-5
counters/`0117`/`0104`; 0x120/0x121: the three delegation rows and the holder's binding). Reproduced exactly (header RU and results root): 47968 DELEGATION_SET (bare, nonce 0, no marker) 165,650 =
90,000 + 34,700 + 50 x (227 + 178 + 178 + 146 + 90); 47987 (nonce 1) 153,850; 47978 IDENTITY_CREATE `pantea_pipar` 234,350 (marker absent: +90); 48416 IDENTITY_CREATE `canondee` 229,450 (V55.5: 1,417 + 146 bytes);
48011 principal-bound DELEGATION_SET (scope 1, holder = principal) 165,650. The 48011 delta (+4,500, one 90-byte record) is the `0904` marker of the signer, and 48273 (principal-bound 0x102, nonce 0, first tx of the wallet, RU 139,100 = 90,000 + 37,300 + 50 x (146 + 90)) confirms it from the real commit:
**`tx::prove` writes `0904 || signerAddress` (value `09040001`) once per wallet-signed tx whose signer has none, bound to a principal or not** (47396 and 48251 had one, RU 134,600; FEE-MARKET 5.4's "skipped for a principal-bound tx" is
wrong for an address without a marker). `bound_tx` now writes it for every `!session` tx (the earlier `bare || 0x120` restriction is gone); the grant / profile unit-test pre-states now hold the marker the real signers had.
The two txs of block 48416 / 48318 listed twice are fork siblings (same tx in two blocks of one height).

**First failure leaf on chain: block 49286 (0x121 DELEGATION_REVOKE, rule 8).** The revoke names `allTokens` 0 while the row 47968 set has `allTokens` 1, so the handler fails 0x2120 DELEGATION_ABSENT.
The header results root `bf22bb9e...` equals the leaf `(txId, 0x2120, 0, fee, 129,700)` (the success leaf `2c2d3f19...` and 0x2120 with detail 0x10000 / 0x2121 do not): **a failed tx keeps its nonce bump,
pays the fee, and its computation is sigWork + opWork (+ envelope bytes) = 129,700 with no handler growth; the handler overlay is dropped** (V52.7 / FEE-MARKET 5.2 were [INF] until now). `bound_tx` takes this path
(`leaf`) only when the handler metered nothing but the base work and wrote nothing (`out.work == base_op_work + 12 x len(0109)`, `out.growth == 0`); any other failure stays `unsupported` (whether a failed handler's
`Meter::add` work or growth is kept in the charge is not known). Block 49286 is rule 8: `bound_tx` accepts rule 8 and models it as rule 7 (the spec has no rule-8 entry; a note is printed).

**RATING_SET with targetKind 2 (wave target), first at block 48305.** The Mac stopped with `Op::check rejected the RATING_SET (0x10d, 0x40000)`: the rule in `check_rating` was `matter == 1 && targetKind == 1 => category rules`,
so a matter-1 rating of a wave fell to the branch that wants a zero category. The real tx (matter 1, `quality` = category `5d871351..`, value 1000, priorVersion 0) is valid: **matter 1 follows the category rules for both
target kinds** (`if m == 1`). The handler `rating_set` then runs `wave_rep::set` (V56.1): an inline `Meter` of 3 x 3,700 = 11,100 first (before any check), the wave record `0501 || wave` (0x1002 if absent), the rater is not the
wave's controller (0x2701), `Reader::is_member(rater)` on the wave's read group (0x260a, `submission::is_member`: 3,700 per group read, 2 reads = 0401 + 0402 for a read group with version 0; the zero group is public
and free), and then the same rating write set as kind 1 (`0701`, `0702`, `0706`, `0703`, the two `0704` totals rows of kind 2) with **no per-wallet 3,700** (that charge is kind 1 only). Reproduced: the
two `wave` vectors of `rating_identity_ru.json` (172,700 and 215,150; `tests/rating_exec.rs` now runs 19 of 20) and the real 48305: RU 213,850 = 90,000 + 11,100 + 2 x 3,700 + 50 x (353 + new bytes) with both totals rows existing
(each missing row is +160 bytes = +8,000 RU), results root `c8e8ed7b...`. The test (`wave_rating_of_48305_matches_the_header`) builds a synthetic pre-state (a read group whose include list holds the rater);
on the Mac the real read group may differ: what the diff can show is (a) whether the group reads are really two (RU), (b) `0704 02 <wave> 01 ffff..` / `... 5d87..` raters/sum, (c) `0703`, `0706`, `0702 02 ..`.
**Mac diff of 3a0474f: predicted 222,450 vs real 213,850 (+8,600).** The synthetic state reproduces 213,850 only with 2 group reads and both `0704` rows existing; 222,450 = 213,850 + 16,000 - 7,400, i.e. the executor on the real state charged 0 group reads and two new totals rows (or 2 reads + 172 bytes, which no record size explains: a record is 64 + key + value, the new ones are 0701 189, 0702 168, 0706 172, a totals row 160). The write set of the executor equals the real one byte for byte, so only what counts as *new* or *metered* differs. `0109[principal]` was missing from the 0x701 want list (added: the base work is 12 x len(0109)). `rating_set` kind 2 now notes `0x701 wave diag: read group .. = N metered group reads; 0703 count ..; 0704 category row / all-categories row present or ABSENT; 0109 ..` (`meme-node execute -v`): the Mac run shows which of the two readings holds (ABSENT = the prefetch/pre-state lacks the row).
**48305, second Mac diff (real wave bytes).** The real wave `a946f5e4..` (0501, 231 bytes) has controller `2f76b3b7..`, **read and post groups zero (public)**, admin group `e48a72ff..` version 0 (0401 version 1, 0402 allow-list mode with 3 principals), policy version 1, cid 36 bytes, origin 2. A zero read group costs nothing, so the two group reads
of the real RU 213,850 are the **admin group's 0401 + 0402**: the owner test of V56.1 step 4 is modelled as `is_member(admin group)` (a member, like the controller, gets 0x2701; [INF]), then `is_member(read group)` (0x260a). With the real wave the executor gives 206,450 before this change and 213,850 after (unit test
`wave_rating_of_48305_matches_the_header` now builds the real wave, the 0401/0402 rows of the admin group and both existing totals rows; results root `c8e8ed7b..`). The 0x701 want list also prefetches the admin group's membership rows (before, a missing 0402 read as absent and silently charged the same reads). Model notes are now appended to the RU / bytes / results-root divergence (`tx results: ..` detail),
so a mismatch shows the `0x701 wave diag` line (reads, 0703 count, 0704 rows present / ABSENT).
**48305, third Mac diff: the wave totals key.** The real rows are `0704 02 <wave> 03 <cat>` (68 bytes; categories `5d871351..` value sum 0x18b829 / 33 raters and all-ffff sum 0x1bc99f / 50 raters), the third byte is **3 for a wave target** (the matter for a principal target: 1, or 2 for the clause totals): `money::totals_axis`, used by `add_totals` and the want list. With the key matching, the rows are found, both read as existing and RU is 213,850 (before: both ABSENT, +16,000). Fourth Mac diff: the **whole rating family of a wave target sits under axis 3** (`km = totals_axis(tk, matter)` in `rating_set` and the want list): `0701 <rater> 03 02 <wave> <cat>` (value index 1 = the slot in the axis-3 list), `0702 02 <wave> 03 <cat> <rater>`, `0703 <rater> 03` (real value spent 0x5208 / count 2 / rater index 0x68 after the tx: an existing row, count 1 before) and `0706 <rater> 03 00000001`; no 0707 write (0707 and the scan counters still use the matter [INF for a first axis-3 rater]). The unit test asserts the four real values byte for byte; RU stays 213,850. `is_member(admin group)` resolves 0401 (version 1) -> 0402 version 1 (2 reads), unchanged.

Open [INF]: which word of the wave is the "owner" for 0x2701 (the controller is used), `Reader::cap` (metric 1 clauses) is not metered, a kind-2 rating with a zero category (matter 2) is untested.

**Section-4 items of 47643..49298 (11): 47680 (grant, rejoin, grant), 48578, 49196, 49197 (x2), 49199 (x3), 49298, all grants (0002...) except the 166-byte rejoin.** `predict_sys::grants` executes grants and
rejoins (V11.1); nothing is refused. The one silent input is the account weight at join of a *new* account (`cx.tdh.weight_of(applied, ..)`, falls back to 0 when the applied day's TDH table is not loaded):
a mismatch in `0c12` bytes 74..82 / `0c15` of those blocks (49196..49199, 49298) means that table was missing, not that the grant model is wrong.

**Compare on the Mac:** 47814 (state root f8 `6f78b813...`; RU 145,300, results root `5c0d8781...`). 47814 now matches the Mac diff (kind-2 credit of `a5dce742..`, no kind-1 write). Per-key suspects for the later blocks: the recipient's `0901 02` row (credit), a `0901 01` write (must not appear), `0005 03` / `0003 03` (change only for RU 167,950),
sender `0901 02 <a96d4549..>` (amount + fee).
 The later bare-wallet transfer blocks with RU 145,300 (nonce > 0; 48107, 48174, 48212, 48413, 48514, 48530, 48548, 48578, 49070) add no record, so they credit an existing kind-2 row (bound or not; never a kind-1 row); blocks with 167,950 (47964, 47975, 48109, 48255, 48318, 48466, 48479, 48565, 48842, 48846,
49031, 49290) are new unbound recipients (kind 2 + number); 47934 (157,100) and 49205 (152,600) are nonce-0 / marker cases of an existing recipient.

## Rule 8 at block 49159 (header rule 8, schedule rule 7)

The Mac executor matches 2,523 blocks (46636..49158) and stops at 49159: state root predicted from rule 7, header `rule` 8. Headers of the export: 49158 is slot 53279 with rule 7, 49159 slot 53280 with rule 8, so the activation slot `a` of the rule-8
schedule entry is **53280** (the first slot of day 20789; rule 7 started at the first slot of day 20788, 50400). The commitment's `rule` word and the schedule root (`RuleScheduleRoot` over the entries with `a <= slot`) both change there.
No binary we hold has the entry: 0.29.0 (`validator-0.29.0`) registers versions 1..7 (RULE-SCHEDULE.md, REGISTRY of 7 lists, v7 = v6 + the 0x0660..0x0668 params), and only names the ptdh / moderation families "unused until rule 8" (V46.3).
So the entry is derived, [INF]: `execute::rule_next_candidates` builds v8 (a = 53280, b = slot time or 0, word 0) with the previous entry's params, none, only 0x061d, or without 0x061d, and `execute` tries the rule word alone and then each candidate against
the header state root of the first block whose header rule is newer than the schedule (the tree roots are right, only the rule word and the schedule root move). A match is adopted for the rest of the run ("rule-8 schedule entry candidate `..` reproduces the header state root", with the
candidate name = the evidence); without a match the run prints the commitment words (`no rule-8 schedule entry candidate matched ...: tree1 .. sched .. header_state_root ..`) so the schedule root can be searched offline over other parameter sets. Not verifiable here (no snapshot in this checkout): the Mac run decides.

**Update: the real rule-8 entry.** The Mac read it from the RuleSchedule file embedded in the installed 0.30.0 binary (spec branch `notes/rule8-schedule-0.30.0`, `RULE8-SCHEDULE-0.30.0.md`; entries 1..7 identical to 0.29.0): version 8, **three** params (`0x065d` u64 1000, `0x065e` u64 2,592,000,000 = 30 days in ms, `0x065f` u16 30; the ten params of v7 are not inherited), `a` = 53280, `b` = 1,796,169,600,000 (= slot time), word zero. `execute::rule8_schedule_entry` holds the 92 bytes (`RULE8_ENTRY_HEX`) and the executor loads it into the schedule up front (it is inert before slot 53280: the root only covers entries with `a <= slot`); the candidate search above stays as the fallback, with the real entry first. Whether the commitment then equals `314210b1..` at 49159 could not be checked here (no snapshot): if not, the unknown piece is the leaf / param-hash function or a root word, and the printed `words:` line says which.

## Day-20789 roll block 49159: the three missing ops (`0118`, `1101`, `1104`)

The Mac diff of 49159 (rule 8 entry in): real commit 181 ops, executor 178, three missing, the roll itself identical. They are two system steps the executor did not model:

* **`membership_day::at_day_start`** (STATE-FAMILIES-A 0118; native membership, import done): at the first block of a UTC day `0118 <day u32>` = {height u64, head b32, changes u64, wallets u32} is written from `0117` (56 value bytes). Real: `0118 00005135` = height 0xc006 = **49158 (the parent's height, [INF])**, head `f01cde65..`, changes = wallets = 22,684 (0x589c) = the `0117` record itself, so the numbers come from the membership log, not from a count over the day. Written only from day 20789 (day 20788's first block was inside the import); records older than 7 days are removed [INF boundary: the compare at 0x103226a2c]. `predict_sys::membership_day`.
* **`queue::run`, the day gate** (STATE-FAMILIES-DECODED 1.3): when the head bucket's whole UTC day has ended and no item is left (`headSeq >= count`), the bucket count row is zeroed (**`1104 01 <20788>` removed**) and the head moves to the first open day: **`1101 01` = (20789, 0, pending 18)** (pending unchanged: no item ran). `predict_sys::queue_drain`; running an item (`items::run_item_at`: grant expiry, cooldown end, ...) is not modelled and stops with `unsupported: queue::run: item .. is due` instead of being skipped.

Unit test `day_roll_of_49159_writes_0118_1101_and_removes_the_old_bucket` reproduces the three real values byte for byte from the pre-state (0117, head (20788, 0, 18), the 20788 bucket row).

## 49194 (day-20789 daily apply): a candidate without attested weight writes no tally row

Mac diff of 49194: two extra predicted writes, the zero-valued `0d05 5135 5135 410b3ab2..` / `0d06 5135 5135 f75c0159..` pair (day twice in the key). The first reading (an unchanged re-put of a row written by 49159) was **wrong**: the Mac checked that neither row exists in any real commit 47660..49462 or the snapshots; 49159 only deletes the day-20788 rows, and 49193..49195 put the single tally rows `e154c876..` / `ee3c1319..` (which already match). **The real tally writes a row only for a candidate with a nonzero total**: `state_predict::put_tally` skips a `0d05` / `0d06` row whose total is zero and which does not exist yet (and an unchanged row); an existing row is still updated, even to zero. Unit test `a_candidate_with_total_zero_writes_no_tally_row`.
The drain in `queue_drain` assumed a head of day 20788; the Mac says the old snapshots hold `1101 01` as (day, u128 counter) and `1104` keys of the `0x5151..` form, so that inference stays a guess that happens to give the right ops at 49159.

## Rule-8 HANDLE_CLAIM (0x103), spec V86

At rule 8 (`Rules::version >= 8`, from the header rule; rule-7 claims keep the old model) `exec::h1xx::handle_claim` additionally **meters 2 N + 3 reads of 3,700** (N = the 0101 wallet count of the claimant, no dedup; the cap of 16 only bounds the admission, not the meter) and **writes `0132 | identity id` = `01320001 | u64 claim time`** (key 34, value 12, 110 new bytes; the 0132 want key is prefetched). Everything else is the existing claim: new `0105` (123 + h, 0 when a row exists), the old handle's row (status 2, `reservedUntil` = claim time + `handleClaimWaitMs`, 123 + h_old only when absent), the `1102` item (133 + h_old, bucket = the day of the due time), and the `0101` growth is `max(0, h - h_old)` (`Exec::put` charges growth only, so a shorter handle is not credited). The wait comes from the real rule-8 schedule entry (`Rules::handle_cooldown_ms` = param 0x065e via `execute::rule8_param_u64`; 0x065d 1000 and 0x065f 30 are available the same way and unused). The pre-state flags are **Mac observations now** (run 24, `derived-handle-claim-prestate.run24.tsv`): 50384 new absent / old present / marker present, h 11 vs 12, 0101 72 -> 71, N 3; 51632 new absent / old present (7-byte handle) / marker present, h 10 vs 7, 0101 67 -> 70, N 1, 1102 of the old handle absent; 51969 new absent, first claim, marker ABSENT (the commit puts it), h 5, 0101 60 -> 65, N 1; nonce 0 in all three. This replaces V86's solved flags for 51632 (new present / old absent): the observed set gives the same 532 bytes (146 + 133 + 140 + 110 + 3). Reproduced as synthetic states in `tests/handle_exec.rs`: 50384 (193,850), 51632 (178,900), 51969 (176,250), plus the 0132 bytes and a rule-7 claim without 0132 / reads.
Not modelled / ambiguous for the spec thread: the guards of 0x065d (handleMinTdh: is the compare on the principal's TDH, the sum over bound wallets, and which code fails it?) and 0x065f (season: what a season day does to a claim); the position of the 2 N + 3 reads relative to the 0x1001 / 0x2103 / 0x2104 checks (the meter is charged first here, which only matters for a failed claim, none on chain); whether `0132` is rewritten by a later claim (it is, with the new time, growth 0) or kept as the first claim time; and whether the claim-time word is the slot start (used) or another clock.

## Rule 9 (header rule 9 from day 20790, slot 56160)

The real v9 schedule entry was read from the official 0.31.0 binary (spec branch `notes/rule9-schedule-0.31.0`, `RULE9-SCHEDULE-0.31.0.md`; entries 1..8 unchanged): version 9, five params (0x0611 recoveryDelayMs 2,592,000,000 ms, 0x0614 maxSharedMembers 16, 0x0615 policyDelayMs 172,800,000 ms, 0x0650 policyFeePerDay 1e19, 0x0690 everydayReserve 1e18, the last new in 0.31.0), `a` = 56160, `b` = 1,796,256,000,000 (= slot time), word zero. `execute::rule9_schedule_entry` (`RULE9_ENTRY_HEX`, 135 bytes) is added to the schedule up front next to rule 8 (inert before slot 56160) and is the first candidate of the late-rule fallback. `tx_exec` now accepts rule versions 6..=9 (rules 8 and 9 use the rule-8 handler models; `Rules::chain(9)` equals rule 7 plus the rule-8 handle-claim terms). The values of 0x0611 / 0x0614 / 0x0615 equal the defaults already in `Rules`; 0x0650 and 0x0690 are not read by any modelled handler (no policy-fee or everyday-reserve write is implemented). What rule 9 changes in the ops (the v9 Definition row) is not known: the first rule-9 block will show it in the write-set diff. VOTE_SET member reads stay open (the vote GroupRef is zero). The V89 prestate table (`derived-v89-prestate.run27.tsv`) was not needed for this change and is not used here.

## VOTE_SET credit reads (spec V91.3)

`decisions::vote::set` reads the voter's credit (one metered 3,700 per bound wallet, V90.9) **only when |new| > |old| or the sign flips** (new != 0, old != 0, signs differ); a removal, an equal amount and a same-sign shrink read 0. This is 22 of 22 VOTE_SET blocks (50276 shrinks 104,886 -> 100,000: 0 reads, RU 201,100; 50451 and 50465 grow: N = 3). The rule is `exec::decisions::vote_set_credit_meter(new, old, n_wallets)` with a unit test of the V91 cases. **There is no VOTE_SET (0x606) handler in this executor** (`exec::run::dispatch` has none and `EXECUTABLE` does not list it), so there was no vote handler or vector to change; wiring the helper into a handler needs the whole write set of `vote::set` (0607 / 0609 / 060e / 060f / 0612) first. The "puzzle" of V91.3 (decision with budgetScope 1: constant 3 reads or N) stays open. No policy fee exists in 0.29.0 and rule 9 changes no executor value (V91.1), so the rule-9 entry needs no handler change.

## SUBMISSION_CREATE / SUBMISSION_WITHDRAW / VOTE_SET (0x604, 0x605, 0x606; spec `EXECUTOR-0604-0605-0606.md`, PR #175 + V92)

Handlers: `exec::submission::submission_create` (0x604), `exec::decisions::{withdraw, entry_leave_writes}` (0x605), `exec::vote::vote_set` (0x606); the shared 0601 reader is `exec::vote::DecView` (kind, credit source, credit scope, min/max vote, per-entry cap, participation and voting windows, first result, time lock, max entries per author, due, disposition, entry count, endedHeight, creditor shift handled). All three are in `run::EXECUTABLE` and `dispatch`; 0x606 base work 103,800 is in `base_op_work`; `Op::check` follows spec 1.1 (zero ids, version 0, |amount| > maxVoteAbs, scope not in {1,2}; the `contentCid` CID test of 0x604 stays a length test). Rules gained `max_active_entries` (1,024) and `max_votes_per_voter` (256) and `ptdh` (false).

Check order, codes, reads, write sets and RU are the spec's (sections 2 to 4). Differences worth knowing: V95: 0610[last] is deleted on every withdraw (index == last: the only 0610 write; index < last: put 0610[index] := last id, re-index the moved 0603, then delete 0610[last]); the withdrawn entry's active byte is 3 and the decision's endedHeight := height. V95: `Room::test` order is (a) the credit read (N x 3,700 for source 1), (b) the room test 0x2603, (c) the votes limit 0x260d, so a 0x260d refusal pays the credit reads too. V92 (applied): only credit source 1, or source 3 with ptdh on, meters 3,700 x N bound wallets; the "constant 3" of spec 8.1 is superseded. `workqueue::cost_at(rule, ..)` carries the rule-6+ queue prices (75,300 / 8,700 / 5,000, 0xf37 = 14,800); `queue::run` already takes the first due item on any budget and `max_items` 0 takes none.

Test: `tests/decision_exec.rs` runs the 113 vectors of `testdata/executor_0604_0606.json` (60 tx vectors through `apply` over a store built from each vector's abstract pre-state, 52 block vectors as an RU model check, the python replay vector not run; 2 vectors stop at gap 8.6 and are asserted as such). 0607 / 0609 / 060e keys are compared as the multiset of their 32-byte fields (order is gap 8.5) and 0612 by family (it is a singleton in the executor).

Section-8 gaps and what each path does:

| gap | path | result |
|---|---|---|
| 8.1 credit N / constant 3 | N = the voter's 0103 rows, metered per V92 | modelled; the credit VALUE comes from `hooks.rating_cap` (`cap_unchecked` skips the 0x2603 test with a note, else `Gap`) |
| 8.2 walk retry (`votes::walk`) | Room::test fails 0x2603 and endedHeight != 0 and >= budget f2 | `Res::Gap` |
| 8.3 prune meter credit | `entry::change` deleting 0604 history rows | closed (Update 8): no credit, no growth; at most 2 rows per call |
| 8.4 ordinal counter (`wc4`) | a vote that grows an entry total needs `hooks.entry_ordinal` | `Res::Gap` when None (so the forward executor stops at the first growing vote; the field is not guessed) |
| 8.5 key field order 0607/0609/060e/060f | voter-first as before | unchanged, vectors compared order-free |
| 8.6 vote-group `member` reads, non-zero GroupRef | non-zero vote GroupRef | settled (see "Update 3"): `Reader::is_member`, wanted and read like the submit group |
| 8.7 `vote::approve` (kind 2), entry total formula | kind-2 decision after a write; total = signed sum | `Res::Gap` for kind 2; the sum is noted |
| 8.9 removal byte accounting, 0612 layout | deletes add 0 growth, no refund modelled; 0612 is the existing singleton layout | modelled, unverified |
| 8.8 0.30.0 / 0.31.0 handler differences | none known | not checked |
| `vote::reducing` (0x261c) | predicate not decoded | input `hooks.vote_reducing`, noted when unset |
| 8.10 | 52-block pre-state is flags | RU model check only |

### Update: gap 8.4 wired, V94 folded in, 0x260d read order

* **8.4 ordinal counter.** `tx_exec::execute_txs_opts` keeps a per-block `ordinal` (starts at 0 each block [INF], +1 for every 0x606 that ran `entry::change`, i.e. an Ok 0x606 that wrote a 0603) and passes it as `hooks.entry_ordinal`, so a growing vote no longer stops with the 8.4 `Gap`. The start value stays an inference; a Mac diff of the first growing VOTE_SET (`wc4` of the 0603 value) decides it. The forward replay from the 46635 snapshot could not be run in this sandbox (the chain bodies here end at 39199 and no 46635 snapshot exists), so no new stop block is claimed.
* **8.6 / 8.7 / 8.2 / 8.3** are unchanged: spec V94.7 lists them still open, so they keep their named `Res::Gap`.
* **0x260d vs spec 4.1 step 16: superseded by V95** (see Update 5): the vector was wrong, the credit read comes first and a 0x260d refusal pays it.
* **V94 (spec PR #177).** Vectors refreshed (114; credit source 1 carries the N reads). Credit: N reads only for source 1 (V92.3, V94.5; source 3 with `Rules::ptdh`, which is off). Price selector: selector 2 prices (`Rules.work_selector` 2) already apply to rules 6..9, so rules 8 and 9 use them (rule 9 is [BIN] of 0.29.0 only). systemChunkItems is Rules +0x3f8, id 0x0802, default 1,024 (`CLEAN_MAX_ITEMS`, [INF]). The 0611 job predicate and reduction arithmetic, the voter-step and job-step prices are pure helpers in `exec::decisions` (`scan_job_mode`, `reduce_vote`, `voter_step_price`, `job_step_price`) with a unit test; the scan step itself is not part of the tx executor and no block exhibits a voter-step or job-step price.

### Update 3: 0611 checks, gaps 8.6 / 8.7 / 8.2 by static analysis, forward replay script

Static analysis only. 0.27.1 has no waves/decisions code at all, so the 0.29.0 x86_64 slice was read (read-only `llvm-objdump`, never run).

* **8.6 settled.** `VoteInputs::member` and `SubmitInputs::member` are the same tail jump to `Reader::is_member` (r9d = 0), and `vote::set` reads the vote GroupRef at decision offset 0x160 (@79, b32 + u32). So a non-zero vote GroupRef is checked exactly like the submit GroupRef (membership reads, same meter), and `vote_set` now does that (`want_vote_set` prefetches the member keys). All 114 vectors pass with it. The `Res::Gap` for a non-zero vote GroupRef is gone.
* **8.2 refined, still a Gap.** `Room::test` returns `Ok(Option<code>)` (codes include 0x260d and 0x2603). The retry gate decoded from the binary: when the code is 0x2603 / 0x260d and `endedHeight >= budget.f2` and a budget exists, `votes::walk` runs, `charge_walk` meters it, and `Room::test` is called a second time. The executor stops with a named Gap exactly there (`endedHeight != 0` guard kept for synthetic vectors). Missing: `votes::walk`'s read set and `charge_walk`'s formula, not decoded.
* **8.7 `vote::approve` (kind 2) kept a Gap.** The call structure was read but not the 060a result record layout, the meter formula, or the threshold/ballot semantics; there is no kind-2 data on chain or in the vectors to check a guess against. Missing: those three, from the spec thread or a kind-2 vector.
* **8.3 untouched** (prune meter credit).
* **0611 (V94).** The helpers (`scan_job_mode`, `reduce_vote`, `voter_step_price`, `job_step_price`) are unit-tested (`decisions::tests::v94_job_predicate_reduction_and_prices`). They are NOT wired into `day_roll`'s "vote-job" / "vote-job-step" Gaps: the predicate needs the voter's credit (`ScanCredit::credit`, which the executor does not compute yet) and the 0609 decision pre-state, and the 64-byte placement of the decision / voter inside the 0611 record is not known (the committed puts only show the 29-byte head: mode u8 | next u32 | num u64 | den u64 | start u64). `tests/v94_0611_data.rs` (env-gated `#[ignore]`, `MEME_SPEC_DATA=<spec/data>`) checks that head against the 16 committed puts of `state-full/derived-0611-numerics-46328-tip.run11.tsv`: six jobs of 2+4+3+2+3+2 puts, all mode 2, num < den, `next` counting down to 0 one per put, `start` = the first put height of the job, a delete after each job (and one bare delete at 46453 with no put in the export), plus the V94.2 reduction arithmetic and prices on the real (num, den). It passes here against the spec clone. What is not checked: `scan_job_mode` on real decisions (pre-state missing).

#### Forward replay script
`scripts/forward_replay.sh` wraps the replay past block 49195 from the kept 46,635 snapshot, with `--no-borrowed` (no input from the real commits). Not run in this sandbox (no 46635 snapshot, bodies end at 39199). On the Mac, once the day-20789 TDH table is fetched into `spec/data/tdh-account-weights-all-20789.json`:

```
cargo build --release
scripts/forward_replay.sh --data <spec/data + export> --snapshot <46635 snapshot> --to 49230 --out ~/forward-replay-1
```

which runs exactly `meme-node execute --data <spec/data> --snapshot <snap> --state-dir <out>/state --from 46635 --to 49230 --no-borrowed --report <out>/report.json -v` and prints: the exit code, the last matched block, the run summary, the first stop (`FIRST DIVERGENCE ...` for a root or write mismatch, or the `Error:` line with `unsupported:` / `no data:` / the named Gap), the `[day-roll]` lines, and on a state-root mismatch the `words:` line (all commitment inputs of that block, new `ROOT MISMATCH` line in `execute.rs`) plus the words that moved since the previous block. The header holds only the root, so the real words are not printed; compare the moved word with the Mac's own. Extra `execute` arguments go after `--` (for example `--guess roll-no-jobs`, `--fee-cover waves`); the full log is `<out>/replay.log`. Use a fresh `--out` each time.

### Update 4: the 0611 record, `ScanCredit::credit`, the scan voter step, and the 8.2 walk (static, 0.29.0 x86_64)

Read-only `llvm-objdump` of the 0.29.0 slice (never run). Symbols: `decisions::scan::{run, step, start, unit_price, budget_of, decision_of}`, `<credit::OfState as ScanCredit>::{credit, reads}`, `decisions::credit::credit`, `typed::waves::VoteReduce::{to_fields, from_fields}`, `votes::walk`, `vote::charge_walk`.

**0611 `VoteReduce` layout (closed).** Seven fields in this order: voter b32, decision b32, mode u8, next u32, num u64, den u64, start u64 = 4 + 32 + 32 + 1 + 4 + 8 + 8 + 8 = **97 bytes**, equal to the committed `derived-0611-lengths` (97 for every put). `start` was already read from the puts; the two b32 are the first 64 bytes the numerics file does not carry. The first b32 is the voter (it equals the first b32 of the 0609 row and of the 0607 keys: `derived-0611-v416-5` "5 distinct first b32, 5 of 5 equal a 0609 first b32"); the second is the decision (0609's key is voter, decision; `step` builds both from the 060f row (voter b32, decision b32) at `scanNext - 1`). In `scan::step` the creating step writes `mode = 1 + (endedHeight < 0609.f2)`, `next = 0609.f1` (live votes), `num = credit saturated to u64`, `den = 0609.f0` (spent), `start` = the block height; the put is `records::write` of key 0611 and the same step decrements 0612. The committed shape (a creation put with `next` = votes, one put per step counting down to 0, then a delete, six jobs of 16 puts) follows from this.

**`ScanCredit::credit` (closed for sources 0..3 with ptdh off).** `OfState::credit` forwards to `credit::credit(self.slice, voter, decision, config, cap, ptdh, flag)`; source = config byte +0xde (the decision's credit source): 1 without ptdh is `ratings::cap::cap(state, leaves slice, voter)` = `bound_wallets(voter)` then `cap_wallets` over the applied day's wallet leaves, the same number the rating scan uses (`WalletLeaves::cap`); sources 0, 2 and 3 (ptdh off) are credit 0; 4 reads a rating total (`keys::rating` / `rating_total`, clamped at 0), not wired; ptdh on goes through `bound_wallets` + `cap_wallets` + `room_reads`, not wired. `reads()`: source 1 = bound wallets + 1, source 4 = 1, others 0 (ptdh off), so the voter step price is 14,100 + 3,700 x reads (V94), 21,500 for a finished decision. The job predicate (V94: no job iff not r13 and credit >= B, B = f4 for credit scope 2 else f0, r13 = endedHeight >= f2 and f1 > maxVotesPerVoter [Rules +0x458]) is exactly `step`'s: `cap` passed to `credit` is u128::MAX when r13 else B, and the comparison is `credit >= B`.

**Wired (`day_roll::vote_voter_plan`).** The vote-scan voter step now reads 060f, 0601, 0609 and the bound wallets, prices itself (`voter_step_price`), and puts the 0611 job (`VoteJob`) when `scan_job_mode` says so; the old `vote-job` Gap is gone (`RollIn` got `height`). Test `the_vote_scan_step_opens_a_0611_job_when_the_credit_is_below_the_spent_budget` and, env-gated, `tests/v94_0611_data.rs` (the 16 puts). Named Gaps that remain in the voter step: `060f-absent` / `0601-absent` / `0609-absent` (state not present), `vote-finished` (status 3 or 4: the step runs `votes::leave_list` and puts 0609, price 21,500; the writes are not wired), `vote-status`, `vote-credit-4`, `vote-ptdh`, `wallet-leaves` (no leaves table of the applied day). `Rules::chain(7)` supplies `maxVotesPerVoter` (256) and `ptdh` (off); a later schedule value is not read. **Not checked against real data:** the job predicate on a real day-20789 scan (the first run past 49,195 on the Mac, once the 20789 leaves file exists, will show the first `[day-roll] ... vote job` lines to compare with the next 0611 puts).

**`vote-job-step` (still a Gap).** The job step needs the voter's vote at `entry_at(next - 1)` and then release / remove / entry change writes; the arithmetic and prices are in `reduce_vote` / `job_step_price`, the writes are not wired.

**Gap 8.2, `votes::walk` and `charge_walk` (decoded, not wired).**
* `vote::set` calls `walk(state, ctx, voter, decision, &decision, &mut budget, limit = Rules +0x458 maxVotesPerVoter, now = ctx +8)` when `Room::test` returns 0x2603 (or 0x260d) and `endedHeight >= budget.f2` with a budget present; then `charge_walk(meter, &Work, walked, released)` and a second `Room::test` on a re-read decision.
* `walk`: with `count = budget.f1` and `limit`, it iterates `min(count, limit)` times from the last index downwards (`i = count - 1 - k`); per index it reads the 060e row (`get_present`, 42-byte key `060e | voter | decision | BE32 i`), then the 0603 entry (a raw presence read and a `typed::get`); if the decision status is 3 or 4, or the entry is not active (active byte != 1), it calls `votes::release(voter, decision, i)` and counts it. It returns `(walked = min(count, limit), released)`; when `count <= limit` (the whole list was covered) it sets `budget +0x8` (the f2 field) := `now`.
* `charge_walk`: `cost = walked x w0 + released x w1` (`Work` +0x00 and +0x08: table 2 = 7,900 and 12,600; table 1 = 1,500 and 3,000), added to the meter with the usual overflow-to-0x1009 check (`Meter::add`).
* Why it stays a Gap: the individual reads inside `walk` are not separately metered in the decoded code (only `charge_walk` is), but whether `Exec`'s per-read 3,700 also applies to them, the exact effect of `votes::release` on 0607 / 060e / 0609 inside the walk (it is the 0x60a release path of `decisions.rs`, but its write set when called from `walk` with the moved row is not compared with a vector), and the second `Room::test` outcome have no vector (all 114 vectors miss the retry). What is missing: one 0x606 vector with `endedHeight >= f2` and a 0x2603 / 0x260d first test.

#### Forward replay
Unchanged (Update 3). The first run past 49,195 now exercises `vote_voter_plan` at the vote scan of day 20789 (needs `spec/data/tdh-wallet-leaves-20789.json`, otherwise it stops with the named `wallet-leaves` Gap).

### Update 5: spec V95 applied (spec main 95146c9, 126 vectors)

`testdata/executor_0604_0606.json` refreshed from spec main (126 vectors: 73 tx, 52 block, 1 replay.cmd; `tests/decision_exec.rs::the_126_vectors`, all pass, no Gap-asserted vector). Changes:
* **(a) 0x605.** `entry_leave_writes` deletes 0610[last] on every withdraw (the `delete_last_row` switch is gone, the moderation removal of `waves.rs` uses the same code). The withdrawn 0603 stays with active 3, version + 1; 0601 gets entryCount - 1 and endedHeight := height.
* **(b) 0x260d.** `vote_set` charges the credit read before both refusals (0x2603 and 0x260d); the "conflict" note above is obsolete.
* **(c) budgetScope** = the config `credit_scope` byte (+0xdf): already the check (`d.scope`).
* **(d) 0x261c.** `hooks.vote_reducing` is gone. `vote::reducing(ex, voter, decision)` is true iff the singleton 0611 row exists with first b32 == voter and second b32 == decision (no read metered); used by 0x606 (checked first) and 0x60a (after the 0609 test). 0611 is in both want lists. The 0611 layout the day-roll writes (`VoteJob`, voter then decision) is the one this reads.
* **8.4 wc4.** One u32 per block (0 at the block start), +1 on every `entry::change` (0x606 amount changes, and the vote scan's job steps), a growth stores the value before the increment, a refused or failed tx leaves the counter (tx_exec only advances it on an Ok 0x606 that changed an amount). The scan's job steps are not executed yet (`vote-job-step` Gap), so the executor stops before any block in which the scan would have advanced the counter: the start-of-tx value cannot be wrong silently.
* **8.2 gate refined** (spec V95): the walk retry applies to a 0x260d refusal, and to a 0x2603 refusal only under scope 1 with the credit alone sufficient (`|new| <= credit`), in both cases when the budget row exists and `endedHeight >= f2`; other 0x2603 refusals return at once. The retry stays a Gap (the walk is the 0x60a walk already in `decisions::vote_release_cap`; wiring it into `vote_set` needs the budget_store-with-Ok-result path and a vector).

### Update 6: vote-finished and vote-status closed, forward_replay.sh preflight

Static, 0.29.0 x86_64 (`scan::step` 0x1033361eb, `votes::leave_list` 0x103371730).
* **vote-finished (closed).** The scan voter step of a decision with status 3 (ended) or 4 (archived): no credit; `leave_list` (reads 0612 after the step's own cursor decrement; `slot = 0609.f3`, an error if the list is empty or `slot >= voters`; unless `slot == last` it puts 060f[slot] := 060f[last] and the moved voter's 0609 with f3 := slot; deletes 060f[last]; 0612 voters := last, scanNext := min(scanNext, last)), which also sets the leaver's in-memory `0609.f3 := u32::MAX`; then `typed::put` of the leaver's 0609 (f0, f1 unchanged: its votes stay until a 0x60a walk releases them). Price w5 = 21,500. Wired in `day_roll` (`VoterPlan.finished`), test `the_vote_scan_step_of_a_finished_decision_runs_leave_list_and_keeps_the_voter_budget`.
* **vote-status (closed, no Gap).** The binary has no separate branch: `status - 3 <= 1` is the finished test; every other status takes the credit path (a draft cannot hold votes). `vote_voter_plan` follows that.
* **Still open:** `vote-job-step` writes, `vote::approve` (kind 2), the 8.2 walk retry, credit source 4 and ptdh in the scan.
* **`scripts/forward_replay.sh`** now checks up front that `tdh-account-weights-all-20789.json` and `tdh-wallet-leaves-20789.json` exist in `--data` and, if not, prints the spec-repo commands (`tools/eth_days_fetch.py plan`, `fetch 20789 20789`, `tools/tdh_derive_days.py <OUT_DIR> --days 20789 20789 --write-data`) and exits 3 (`--allow-missing` runs anyway). It never fetches anything. No spec tool writes the leaves file yet; the message says so.

### Update 7: 8.2 walk retry behind a flag, and `summary.json`

**Walk retry (`Hooks::walk_retry`, default off, UNVERIFIED).** BIN structure and formula as in Update 4; no vector contains a retry, so nothing here is checked against chain data. `vote::set` (`src/exec/vote.rs`) runs `Room::test` as a loop. A refusal passes the gate when the 0609 row exists and `endedHeight >= f2`, for 0x260d, or for 0x2603 under scope 1 with `|new| <= credit`. With the flag off the gate stops the run with the named Gap (`walk retry ... decoded but off`). With it on: `decisions::walk_release` (the 0x60a walk: min(f1, 256) votes from the last index, release on status 3/4 or inactive entry, `f2 := height` when the whole list was covered), then `charge_walk` = examined x 7,900 + released x 12,600 (table 2), then the test again on the re-read vote. If the vote ends unchanged but something was released, 0609 is stored and the tx is Ok. A pass that releases nothing and does not move f2 would repeat in the binary until 0x1009; the model stops with a named Gap instead. Test `the_walk_retry_releases_an_inactive_entrys_vote_and_casts_the_new_vote` (`tests/decision_exec.rs`, hand-built state from the 0x260d vector). Open: whether the walk's own reads are metered at 3,700 as well, and the write order of a released vote inside the walk.

**`summary.json`.** `meme-node execute --report DIR/report.json` also writes `DIR/summary.json` (same directory); `scripts/forward_replay.sh` prints it. It holds no paths, addresses or keys.

| field | type | meaning |
|---|---|---|
| `schema` | int | 1 |
| `from`, `to` | int | first block executed (snapshot + 1) and last block requested |
| `first_stop_block` | int or null | height of the first stop; null when every requested block matched |
| `first_stop_kind` | string | `match`, `gap` (a named Gap: the text starts `unsupported: gap in <op>` or `unsupported: day roll [<name>]`), `no_data` (block or TDH file missing), `unsupported` (outside the spec, or an invalid block), `root_mismatch` (state root or a write differs) |
| `reason` | string | the stop text (at most 600 chars); empty on `match` |
| `last_matched_block` | int or null | last block whose state root matched |
| `blocks_matched` | int | blocks whose root matched |
| `rule` | int or null | schedule rule version of the last executed block |
| `generated_at` | string | UTC `YYYY-MM-DDTHH:MM:SSZ` |

Test `execute::tests::the_summary_names_the_first_stop_and_its_kind`.

### Update 8: 8.3 closed (prune of 0604 history rows), dashboard replay panel

Static, 0.29.0 x86_64: `entry::prune` 0x1033c9150 (called from `entry::change` 0x1033c953b when kind 1 and first_result != 0), `Metered::delete` 0x102a89350, `meter::record` 0x102a465f0, `Meter::wrote` 0x1032c1290, `work::record_size` 0x10347e960.
* **Passes.** At most TWO per call. The code is a peeled loop with no back edge (the spec text "while" was too general): pass 1 needs `count - start > 1` (saturating), reads 0604 row `start + 1`, and when its time (first u64) < `due - timeLock` (signed 128-bit; a negative limit never prunes) removes row `start` and sets `start += 1`; pass 2 repeats once with the new start. The new `hist_start` is stored in the entry (0603 value +61) and the rest of `entry::change` (overwrite test, `put 0604[count]`) uses it.
* **Meter credit: none.** `prune` takes no `Meter` and calls no `Meter::add`; its reads go through `typed::get_present` -> `Metered::get`, a plain forward (no work). The removes go through `Metered::delete`, which calls `meter::record` with new size 0: growth = max(0, new - old) = 0 and `Meter::wrote` only adds that to the new-bytes counter. So the deletes give no work and no growth credit and the reads cost nothing. A put of a key deleted earlier in the same tx counts in full (old size 0).
* **Wired** in `vote.rs` (`entry::change` part of 0x606); the Gap is gone. Test `entry_change_prunes_at_most_two_history_rows_without_work_or_growth`. Not seen on chain data (no vector prunes): [BIN] only. Open detail: `due - timeLock` assumes `+0x108` of the decision view is due and `+0xa0` the time lock (consistent with the spec text, not separately proven).
* **Side finding (not wired).** `Meter::wrote` stores the growth per key in a map (a later write of the same key replaces its earlier growth); a delete of a key created earlier in the same tx therefore cancels that key's growth. `Exec::del` does not do this yet; no handler in the covered ops deletes a key it created in the same tx.

**Dashboard.** `src/dashboard.rs` `replay_json` reads `<watcher home>/dashboard-data/summary.json` (the `summary.json` of Update 7; for `meme-node dashboard`, `$HOME/.meme-watcher`) into `/api/report` as `replay`; `dashboard.html` shows a plain-language panel (first stop, last matched block, blocks matched) above the generated "what is missing" table, which is unchanged. With no file it says that no replay result has been saved. Test `dashboard::tests::the_replay_panel_data_reads_summary_json_and_degrades_when_it_is_absent`.

`scripts/forward_replay.sh` now also copies `OUT/summary.json` (only that file) to `~/.meme-watcher/dashboard-data/summary.json` (mkdir -p, temp file + rename); if the folder cannot be created it prints one note and goes on. Proposed vectors for prune (8.3) and the walk retry (8.2): `testdata/executor_prune_walk_verified.json` (the V97-checked version of the proposed file; Update 9).

### Update 9: spec V97 (PR 179) confirms prune, walk retry and the removal bypass; `walk_retry` is on by default

`testdata/executor_prune_walk_verified.json` (29 vectors: the six proposed ones, confirmed, plus 23 added by the spec thread) replays in `tests/decision_exec.rs::the_v97_prune_walk_and_bypass_vectors` with **exact** write keys (0607 / 0609 / 060e are voter-first, 0612 is the bare 2-byte key; the executor's layout already matched). 29/29 pass; the 126 older vectors still pass (126/126). Evidence is [BIN] static (0.29.0 x86_64), checked against the spec thread's own model; no chain data contains a prune, a walk retry or a bypass.
* **Walk retry (8.2): verified by V97, on by default** (`Ctx::new` sets `Hooks::walk_retry = true`; `false` restores the named Gap). The walk's own reads are not metered; cost = examined x 7,900 + released x 12,600 with examined = min(f1, maxVotesPerVoter), paid even when the second `Room::test` refuses (the tx then fails and its writes are dropped; the credit read is paid once). Order: last slot to first; per release `decisions::release_at` (0609 f0 -= |amount|, del 0607, if slot < last put 060e[slot] := last id and the moved 0607 with index := slot, del 060e[last], f1 := last). f2 := height only when the original f1 <= maxVotesPerVoter. No `budget_store` inside the walk (the tx's own 0609 put does it). Gate: 0x260d, or 0x2603 under scope 1 with the cached credit >= |new|, with a budget row and endedHeight >= f2. A pass that releases nothing and cannot move f2 (f1 > max) stays a named Gap (the binary repeats it until 0x1009).
* **Prune (8.3): verified by V97.** At most two passes, strict `<` against `due - time_lock` (time_lock default 0), no work or growth credit.
* **Removal bypass** (vote exists, amount 0, decision status 3/4 or entry inactive): `release_at` + `budget_store` + 12,600 (= charge_walk(0, 1)), nothing else: no `entry::change`, no 0603 / 0604 write, no ordinal increment. f1 reaching 0 deletes 0609 and runs `leave_list` when f3 is a slot.
* The proposed-vector generator and `docs/conformance-proposed/` are removed; the replay uses the checked file.

### Update 10: one fork table (`src/fork_table.rs`, table version 1)

The rule set and its activation points live in ONE table, `fork_table::ROWS` (`TABLE_VERSION = 1`; bump it on any change of a row). Day of a slot: `day = 20770 + (slot + 1440) / 2880` (`fork_table::day_of_slot`); every rule after rule 1 starts on a UTC day boundary.

| rule | activation slot | day | first header height | entry | source |
|---|---|---|---|---|---|
| 1 | 0 | 20770 | 0 | file | 0.27.1 schedule file (`schedule-v1-v5.bin`, spec RULE-SCHEDULE.md) |
| 2 | 10,080 | 20774 | 7,230 | file | same |
| 3 | 12,960 | 20775 | 9,542 | file | same (slots 12960..12961 hold no block) |
| 4 | 18,720 | 20777 | 15,131 | file | same |
| 5 | 27,360 | 20780 | 23,661 | file | same (slot 27360 holds no block) |
| 6 | 47,520 | 20787 | 43,511 | **reconstructed [INF]** (`predict_import::rule6_schedule_entry`, params of the binary table `rule_v6_params`; reproduces the header state_root of 43511..43543) | 0.28.0; its release file is not archived |
| 7 | 50,400 | 20788 | 46,328 | binary, DEFINITIONS table, ten params, word 0 | 0.29.0 |
| 8 | 53,280 | 20789 | 49,159 | binary release file, `RULE8_ENTRY_HEX` (the handle rule: 0x065d handleMinTdh 1000, 0x065e handleClaimWaitMs 30 days, 0x065f handleSeasonDays 30) | 0.30.0 (spec RULE8-SCHEDULE-0.30.0.md) |
| 9 | 56,160 | 20790 | 52,030 | binary release file, `RULE9_ENTRY_HEX` | 0.31.0 (spec RULE9-SCHEDULE-0.31.0.md) |

Not sourced: the real rule-6 entry bytes (the reconstruction is checked only through the state roots it reproduces); rule 10 does not exist yet (nothing is assumed).

Everything that switched on a rule now reads the table: `execute::known_schedule` (file entries + table entries; the run's schedule and the rule 7 to 9 variants), `execute::rule8_schedule_entry` / `rule9_schedule_entry` / `RULE8_ENTRY_HEX` / `RULE9_ENTRY_HEX` (re-exports), `fork_schedule::OBSERVED_RULES` (= `fork_table::OBSERVED`, now rules 6 to 9), `day_roll::RULE7_FIRST_SLOT`, `state_predict::RULE6_SLOT`, `predict_import::FIRST_CALL` and the rule-6 entry's slot, `predict_sys::membership_day`'s day, `votes` test. Behaviour keyed on the rule VERSION (`Rules::chain(v)`, base-work tables) is unchanged.

**PR #134 (watcher-rule8) merge impact.** It edits the same `OBSERVED_RULES` line and test in `src/fork_schedule.rs` (4 rules as a literal). On merge keep `pub const OBSERVED_RULES: &[(u32, u64)] = &crate::fork_table::OBSERVED;` and its added test lines (`execute::rule8_schedule_entry()` / `rule9_schedule_entry()` still exist and give the same `a`); `src/lib.rs` only adds `pub mod watcher_config` (no conflict with `pub mod fork_table`). The watcher can later call `fork_table::rule_at_slot`, `row` and `known_schedule` directly.

Tests: `fork_table::tests` (day formula and day boundaries, entry bytes round trip, rules 1 to 5 equal the schedule file, `every_rule_switch_in_the_archived_headers_falls_on_the_right_side_of_the_table` over `testdata/rule_switches.tsv` = 49 public headers around every switch, and `the_full_header_archive_agrees_with_the_table_when_present` over all 121,709 archived headers when the spec data folder is next to the repo or in `SPEC_DATA`; it also checks that each rule's first header height equals the table's).

Tests changed by the table: `tests/light_newer_rules.rs` (rule 8 is no longer "newer than this build": `max_rule` is 9 and the newer-rule test uses rule 10). PR #134 makes the same edits to that file, so expect a textual conflict there; take the #134 version.

### Update 11: `scripts/mac_runbook.sh` (everything that waits on the Mac)

One script, **dry-run by default** (it prints every command and runs nothing that changes state; the read-only checks of step 1 do run), numbered steps with one `PASS` / `FAIL` / `DRY` / `SKIP` line each. `--apply` runs; the first FAIL stops it; `--steps 1,3` picks steps; `--help` prints the header.
1. **Preflight**: clean clone `~/Code/meme-node-main` tracking `origin/main`, tools (git, cargo, python3), the spec tools and data folder (`--spec`, `--data`), the kept 46635 snapshot (`--snapshot` or found under `~/.meme-watcher`, `~/Code`).
2. **Tor fetch of day 20789** (`eth_days_fetch.py plan`, `fetch 20789 20789`, `tdh_derive_days.py --days 20789 20789 --write-data`): runs only with `--apply` AND `--fetch-tor` AND `TOR_FETCH_APPROVED_BY_EDUARDO=yes`; otherwise it only prints the commands. Only the Meme Watcher's own Tor SOCKS `127.0.0.1:9251` (a small launcher routes the spec tool through it with PySocks; the tool is not changed; if PySocks or the port is missing it stops and says so). If the derivation prints FAIL or errors (as for day 20788) the script **stops and reports**: hand-written files must be flagged `derived_not_checked_against_chain` and are a person's decision. Skipped when both files already exist.
3. **Forward replay** past 49195: `scripts/forward_replay.sh --data ... --snapshot ... --to 49230`; that script copies `summary.json` to `~/.meme-watcher/dashboard-data/`.
4. **Dashboard** (`--apply` only): `git pull --ff-only`, `cargo build --release --bin meme-node`, stop the dashboard this script started (pid file `~/.meme-watcher/dashboard.pid`, killed only if that pid is our own `meme-node dashboard`), start `meme-node dashboard --canonical FILE --port 6529` with `nohup` (no launchd), then check `http://127.0.0.1:6529/api/version`.
5. **Package** (`--apply` only): `scripts/package_mac_app.sh` (the 0.2.0 .app and archive). No Developer ID signing (the packager's own default ad-hoc signature only), no notarization, no `release.sh`, no tag, no publish.

Hard rules, enforced by `guard_cmd` / `guard_path` before any command or path is used (exit 3, tested): never run, stop or signal the official validator / validator-app / lyrebird; nothing inside `keys/ signer/ secrets/ tor/` of `~/Library/Application Support/6529-validator`, and of that folder only `chain/` (read-only); no launchd / systemd / cron, shell-profile edits, `release.sh`, `--publish`, `git tag` or `git push`. Tests: `tests/mac_runbook.rs` (dry run in a temp HOME creates nothing, prints all steps and commands, the Tor gate, the guards, `--help`).

Spec decodes: as of spec main `b992304` (V97) there is no V98 and no note on `vote-job-step` writes or 8.7 `vote::approve` (checked `/mnt/project-files/exchange/` and the spec repo); nothing new to apply, those stay named Gaps.

**Step 6, live follower check (added to `scripts/mac_runbook.sh`).** Read-only, so it runs in dry-run too; it never starts, stops or restarts the follower. It reads `~/.meme-watcher/live-status.json` (written by the Meme Watcher follower: `state`, `latest_block_seen`, `blocks_verified`, `lag_blocks`, `lag_minutes`, `peers_connected` (a count), `plain`, `updated_at`; no addresses) and prints the `plain` sentence. `live-status: PASS` needs `state` following or behind AND `updated_at` (epoch seconds or ms, or an ISO time) under 2 minutes old; a stale file, another state or an unreadable file is `FAIL` with a plain message, a missing file is `SKIP` ("the follower has not written live-status.json yet"). It then does two public GETs, `http://127.0.0.1:6540/` and `http://127.0.0.1:6529/api/report` (`--port`), and prints one line each. The step line is PASS only when the status is PASS and both pages answer. Test: `live_check_reads_a_fresh_stale_or_missing_status_and_never_touches_the_follower` (temp HOME with a fresh, behind, stale, offline, unreadable and missing file; nothing is created or changed).

### Update 12: spec V96 (PR 180): leaves format, `vote::approve`, scan credit source 4, the vote-job step

Source: spec main `dcd1ba1` (`EXECUTOR-VOTE-SCAN.md`, `conformance/vectors/v96.json`, 0.29.0 x86_64 read statically; nothing here is checked against chain bytes: no kind-2 decision, no reduction beyond the 16 0611 puts exists in the archive).
* **Leaves.** `day_roll::WalletLeaves::parse_meta` reads the spec repo's `tdh-wallet-leaves-<day>.json` format 1 (`leaf_bytes` 69, each leaf a hex string: wallet 20, cid 32, u64 BE identity_final, u64 BE wallet_final, u8 n_wallets) as well as the old object form. Days 20787..20790 say `matches_chain_wallet_root: false` (11,201 derived wallets against the chain's 11,197 and a total_tdh 1,957 higher on day 20789): they load, are flagged (`WalletLeaves::is_unverified`) and `execute` prints a note naming that. `tdh-residual-20789.json` (one account, derived 96,970 vs chain 95,013): see Update 13 (applied as a derived workaround). Tests `the_v96_hex_leaf_format_parses_and_flags_unverified_days` and (env `MEME_SPEC_DATA`) `the_committed_v96_leaf_files_parse` (days 20785, 20787..20790 parse with the counts the files state).
* **`vote::approve` (kind 2)** wired in `vote_set` after `budget_store` (`exec/vote.rs::approve`): total < threshold or `max_winners != 0 && nextOccurrence >= max_winners` do nothing; else `Meter::add(w2 = 18,500)`, `entry::leave` (reason 2: active byte 2, version + 1, 0610 swap-remove, 0605 - 1, entryCount - 1, endedHeight), 0603, 060a at (decision, max(nextResultTime + 1, now)) {occurrence = old nextOccurrence, status 2, stage 3, origin 1, pauseId 0, `next` 0, one winner row with u8 = 1 and the entry's w88 / w90 / wc4}, nextOccurrence + 1, nextResultTime := the key time, status 3 iff the new nextOccurrence == max_winners (never for 0), 0601. Named open point (V96 5): which of the two zero u32 words is count and which is next stays unpinned (both 0, noted as `APPROVE_NEXT_WORD_IS_ZERO`); entryCount / endedHeight of `entry::leave` are merged into the single final 0601 put [INF]. `want_vote_set` lists the leave keys for a kind-2 decision. Test `vote_approve_of_a_kind_2_decision` (threshold edge, work +18,500, 060a key time, last winner, cap reached, max_winners 0, nextResultTime u64::MAX).
* **Scan credit source 4 (ptdh off)** in `day_roll::vote_voter_plan`: creditor present -> 0701 `(creditor, 1, 1, voter, category)`, absent -> 0704 `(1, voter, 1, category)`; value sign-extended, negative or absent 0; one read, so the voter step is 14,100 + 3,700 (finished decision 21,500; source 1 N + 1 reads). `DecView` now carries `credit_param` (the category, wire config +2 [INF: the only other b32 before the creditor flag]), `creditor`, `threshold`, `max_winners`, `next_occurrence`. Test `the_scan_credit_of_source_4_reads_a_rating_or_a_total`.
* **Vote-job step** (`day_roll::vote_job_plan`, taken in the scan loop in place of a voter step while 0611 exists): item = 060e `next - 1`; mode 1 or an unchanged result puts the cursor only (22,700); a result that shrinks to a NONZERO amount puts 0607 (new amount, version and index kept), runs the shared `exec::vote::entry_change` (prune, 0604 row, integral, total - old + new, EntryOrdinal + 1; extracted from `vote_set`), puts 0603, 0609 with spent - (|old| - |new|) and the cursor (34,600). `RollOut::entry_changes` becomes the block's starting EntryOrdinal for the transactions (`Guess::ordinal_start`; the system step runs before the txs). **Named Gaps kept (spec silent):** `vote-job-remove` (an item that reaches 0, or whose entry is inactive: `votes::release` vs `votes::remove`, and whether step 1 and the step-4 formula both apply), `vote-job-finish` (the step at `next == 0`: its price and the 0612 re-put), `vote-job-decision` (a job whose decision is not status 2 is removed: price unknown); no 0612 re-put is made per item (V54.3 b: 19 of 36 commits show none). The peek at the next item reads state before the budget test, like `scan::unit_price`. Test `a_vote_job_step_shrinks_a_vote_or_moves_the_cursor`.
* **Forward replay.** The sandbox cannot run it: the spec clone holds the bodies up to block 52,379 (`bodies-all`, correcting the older "end at 39,199" note), the 37,414 snapshot and the family-filtered 47,659 / 49,502 summaries, but NOT the 46,635 snapshot (not in the spec repo; it is the kept file on the Mac), so there is no state to seed from. The check is `tests/forward_replay_mac.rs` (env `MEME_SPEC_DATA` + `MEME_SNAPSHOT_46635`, optional `MEME_REPLAY_TO`): it runs `meme-node execute --no-borrowed` from 46,635 and asserts the first stop block is > 49,195, printing the stop. Expect the next stops among the Gaps above (`vote-job-remove`, `vote-job-finish`) at the vote scan of day 20789 and, if the leaves differ from the chain's, a root mismatch at the rating or vote scan (the note names the table).
* **Runbook.** `scripts/mac_runbook.sh` step 2 now lists which of `tdh-account-weights-all-20789`, `tdh-wallet-leaves-20789`, `tdh-account-weights-20789`, `tdh-identity-weights-20789`, `tdh-residual-20789` the data folder holds, skips when the first two exist ("no Tor fetch needed for 20789") and otherwise first says to `git pull --ff-only` the spec clone; the Tor fetch stays gated (`--apply --fetch-tor` + `TOR_FETCH_APPROVED_BY_EDUARDO=yes`). `forward_replay.sh` preflight text says the files are committed since V96.

### Update 13: the 20789 residual is applied (derived workaround, remove later)

On the spec thread's answer, `TdhTables::apply_residual` (`predict_sys.rs`, one function) sets the chain weight of ONE account (`0x43716e58...a725`) on day 20789 only, when `tdh-residual-20789.json` names that day and account and its derived value equals the loaded table's; `total_tdh` moves by the same delta; any other day, account or mismatching value is ignored. It changes the day-20789 weights that feed the day-20790 roster. `execute` prints `residual_applied: derived_not_checked_against_chain ...` and adds it, with `leaves_unverified: ...` for unverified wallet leaves, to summary.json's `reason`. Disable with `MEME_NO_RESIDUAL=1`; delete the function when the Mac's own day-20789 leaf list replaces it. The wallet leaves themselves are not changed. Test `residual_tests::the_residual_applies_to_one_account_of_one_day_only`.

### Update 14: rule 10 (0.31.1, block 54,903), the rule-8 IDENTITY_CREATE read, and the next named stops

* **Fork table version 2.** `fork_table`: rule 10 at slot 59,040 (day 20791, `b` 1,796,342,400,000), first header block 54,903 (`headers-52380-55539.txt`: 54,902 is slot 59,039 rule 9, 54,903 slot 59,040 rule 10); the entry is the 178 bytes of the 0.31.1 `RuleSchedule` file (13 params, exact bytes from spec `RULE10-SCHEDULE-0.31.1.md`; the file is 2,263 bytes = header 8 + the nine 0.31.0 entries + this one). `OBSERVED`, `known_schedule` (execute loads rules up to 10), `light::exec_check::EXEC_RULE` (10) and `tx_exec` (rule versions 6..=10) follow. Tests: `the_rule_10_switch_is_at_block_54903`, the fixture `testdata/rule_switches.tsv` (54,901..54,905) and the full-archive header test (now also `headers-52380-*.txt`).
* **Rules.** `Rules::chain(v >= 10)`: `max_votes_per_voter` 248 (was 256, [BIN]; the vote scan and the vote walk read it, `day_roll` now takes the rule of the block's slot), `max_grants` 4096 ([INF]: the param `maxGrantsPerGrantor` is matched to the existing `grant::set` counter by name only). `importRecordsPerBlock` 6,400 is read by nothing here (the rule-6 import is over); `maxProposalMs` 30 d, `maxOpenProposals` 20 and `maxRepReads` 256 equal the values already in `Rules`; `maxMergedAliases`, `maxGranteesPerTx`, `maxScopeItems`, `maxNarrowScopes`, `maxRevokesPerTx`, `minGrantAmount`, `grantScanWaitMs` have no reader in the executor (no handler of theirs is modelled).
* **IDENTITY_CREATE from rule 8 meters one more read (+3,700).** The Mac's 0.2.0 watcher, seeded from the 49,502 snapshot, matched 946 blocks (49,503..50,448) and stopped at 50,449 (empty-handle IDENTITY_CREATE, header RU 226,200, executed 222,500): spec V82.4 / V89.11. `h1xx::identity_create` now calls `Meter::add(3,700)` at rule >= 8 (fitted to that one block; the creates at 51,428 and 52,000 are out-of-sample consistent per V89.11; the order inside the handler is not pinned). Test `identity_create_rule_8_meters_one_more_read`.
* **Op schema.** `testdata/op-schema.json` gains the variants `POLICY_SET` v2 / `RECOVERY_START` v2 (+ dailyLimit u128, recoveryDelayDays u16, soloStop u8; RECOVERY_START2 + starters u16, in that order [INF: order from the wallet-page text]) and the ops `IDENTITY_MERGE` 0x113 (from b32, keepHandle u8, maxUnits u16) and `IDENTITY_MERGE_STEP` 0x114 (into b32, maxUnits u16): on the archived blocks 54,114 (0x105 v2), 54,447 (0x10f) and 54,963 (0x113) the body ends exactly where the signatures start, so the wire layout is confirmed and the light verifier no longer reports "unknown tx type"; the txId (EIP-712 field order) is not checked against any signer.
* **Named gaps (no state effect guessed).** 0x113 / 0x114: `unsupported: gap in IDENTITY_MERGE ...` (base work, writes and numeric result codes are in the 0.31.1 handler, which was not read; the one real 0x113 at 54,963 cannot be checked without the 54,962 state). POLICY_SET / RECOVERY_START v2 (first at 54,114, rule 9): `gap in POLICY_SET v2`. IDENTITY_JOIN 0x10f (first at 54,447, rule 9; `exec::h1xx::join` exists but tx_exec has no key prefetch for it): `gap in IDENTITY_JOIN`. DELEGATION_SET at 54,421 (0x120, rule 9) is wired and is the first block that will test the rule-9 path. The archived tx census 49,503..55,539: 0x701 x65, 0x606 x61, 0x901 x54, 0x301 x23, 0x605 x19, 0x604 x16, 0x101 x6, 0x103 x4, 0x102 x4, 0x120, 0x10f, 0x105 v2, 0x113 once each.
* **Mac check.** `MEME_SPEC_DATA=<spec>/data MEME_SNAPSHOT_49502=<snapshot> cargo test --release --test forward_replay_mac from_49502 -- --nocapture` (needs the chain exports of data/chain-exports commit 56941fc in the same folder). It must get past 50,449 and then stop at the named gap of block 54,114 (or earlier at a real mismatch, which is the finding).

* **Update 14b: root-cause candidate for the 50,449 root mismatch.** The extra rule-8 read of IDENTITY_CREATE is the `0001 Meta.tdhCycleCurrent` read that the rule-6 join path (0x10f, via 8) already does for `boundCycle` (spec V79.6, OPS-HANDLERS-1xx 0x10f step 5). The create used `boundCycle = 0`, so its 0102 row (and nothing else: sizes are equal, hence RU matched) differed in a value. `identity_create` now writes `boundCycle = Meta.tdhCycleCurrent` from rule 8 (rules 6/7 keep 0), and `tx_exec` prefetches `0001`. [INF] the `via` byte of a rule-8 create stays 1 (0.30.0 binary not archived); if 50,449 still differs the next candidate is via 8. Verified only by the Mac replay.

* **Update 14c: block 50,604 (first rating removal).** The Mac replay matched 1,101 of 1,102 blocks from 49,503 and diverged at 50,604, a RATING_SET with value 0 on an existing rating (every earlier 0x701 was a create or an update). The census of that commit has 0701 / 0702 / 0704 / 0706 deletes, a 0703 put and no 0704 put: the executor deleted 0701 / 0702 / 0706 but put a zero 0704 totals row. `add_totals` now deletes a totals row whose rater count reaches 0 (RU is unchanged, since a delete and a zero put both add no bytes, which is why only the root differed). The roster / weights writes of that block were not the cause.

* **Update 14d: 50,604 narrowed, and a census diagnostic.** The rater of 50,604 (principal `bcab476f..1c80`) rated target `eb072b96..` in matter 2 (value 69,420) at 48,111, removes it at 50,604 (value 0, priorVersion 48,111) and rates it again at 50,624. The census of 50,604 (0701 / 0702 / 0704 / 0706 deletes, 0703 put, no 0707 / 0708 / 0705) is what the executor now writes by family, and rating removals at 50,709 / 50,719 (0704 d2) / 50,711 / 50,733 / 51,235 (0704 p1/d1) confirm that a totals row is deleted when its raters reach 0, for both matter-1 rows. What no census can show is the value of the 0703 put (`spent -= |old|`, from the 0.27.1 text, versus unchanged). On a root mismatch `execute` now prints the predicted put / delete counts per family and compares them to the spec census line when `MEME_SPEC_DATA` is set (`census family counts EQUAL` or `DIFFER`).

* **Update 14e: 50,604 root cause (prefetch).** Run 31 (spent = sum of |value|, count = rows, removed row = last index) confirmed the 0703 convention, so the put values were right. The lost write was the delete of the rating's `0702` link: `bound_tx` did not prefetch that key for 0x701, and `Exec::del` of a key that was never loaded is invisible (no write, no trie delete), so the commit had 0701 / 0704 / 0706 deletes but no 0702 delete (census: 0702 d1). `bound_tx` now prefetches the 0702 key. The same rule applies to every other op that deletes: its want list must hold each key it deletes.
* **Update 14f: failed RATING_SET (50,692 / 50,696 / 50,700, 0x1001 detail 0x70000).** `tx_exec` already pays a failed handler as a failed-tx leaf (code, detail; handler overlay dropped; nonce kept; fee paid) when the handler metered only the base work and wrote nothing. `rating_set` metered the wallets read (3,700 x N) before the stale-version test, which put these blocks on the refused path. The BIN order (V55.3) is stale test (6), category (7), wallets read (8), so the stale test now runs first and the three blocks take the existing leaf path (RU = base work + sigWork + envelope bytes, same as the failed ops of 47,814..49,286). Unverified until the Mac replay passes 50,692.
* **Named gaps in the archived range up to 55,539:** POLICY_SET v2 at 54,114 (rule 9, the first stop), IDENTITY_JOIN 0x10f at 54,447 (rule 9; `h1xx::join` exists, `tx_exec` has no key prefetch or two-signature ladder for it), DELEGATION_SET 0x120 at 54,421 (wired, untested on chain), IDENTITY_MERGE 0x113 at 54,963 (rule 10).

* **Update 14g: 51,171 (an unchanged rating).** Block 51,171 is a RATING_SET of the same principal, target, category and value (504) as its own rating of 51,168, with priorVersion 51,168. Header RU 165,300 includes the wallets read and the results root matched, so the tx succeeded, but the census has no 0701 / 0703 / 0704 write (only 0202 and the fee). `rating_set` wrote the row again (a new updatedHeight and the 0703 / 0704 rewrites). An update whose value equals the stored one now writes nothing. The census diagnostic also says when it is off (`MEME_SPEC_DATA` unset or no census file).

* **Update 14h: 52,068 (day-20790 residual, a second derived workaround).** The replay matched 2,565 blocks and diverged at 52,068, a block with no transaction, 39 slots after the day-20790 roll and two blocks after the day-20790 daily item (52,066). The day-20790 leaf list and weights table are Ethereum-derived and not the node's (chain item at 52,066: 11,196 wallets / 10,247 identities / total 2,214,902,333; derived 11,199 / 10,246 / 2,214,904,290, V96.1). Same switch as day 20789: `TdhTables::apply_residual_20790` lowers the weight of the one residual account `0x43716e58..a725` from the derived 97,338 to 95,381 (the same -1,957 as day 20789, from V96.1b's statement that the difference at 52,066 keeps the same +1,957 TDH), only when the loaded day-20790 table holds exactly 97,338 for it and total 2,214,904,290; `MEME_NO_RESIDUAL=1` turns it off. It is an inference (the chain's own weight is not published), reported as `residual_applied: derived_not_checked_against_chain`. The rating / vote scans of day 20790 still use the derived wallet leaves (3 wallets more than the chain's list): if 52,068 still differs, the node's own day-20790 leaf list is the next input. No census exists past block 51,390.

* **Update 14i: IDENTITY_JOIN wired in `tx_exec` (first on chain: block 54,447, rule 9).** The tx has two signatures, role 0 (the principal's wallet key) and role 4 (the joining wallet's consent), both 65 bytes. `bound_tx` accepts exactly that list for 0x10f, recovers the role-4 signer over the txId digest and requires it to be the body's `wallet` (verified on the real tx: `tests/join_wire.rs`, `testdata/tx-54447-join.hex`; any other message is an `unsupported`), prefetches the wallet's 0102 / 0114, the principal's 0103 rows, the kind-5 counter, 0117 and 0001, and runs `h1xx::join` (via 8, boundCycle = Meta). The effect matches the run-32 snapshot diff (0102 via 8 with the Meta cycle 0x5136 and index 1, 0103, 010a slot 1, principal wallets 1 -> 2, 0117 rewritten, no 0114). RU is the open number: the header says 283,150 = 2 x 90,000 + 52,300 + 50 x 1,017 while the rule-8 join of 49,339 (V79.6) is 50 x 853, a 164-byte (8,200 RU) difference that the executor does not model (no extra metered read is assumed); if the Mac replay stops at 54,447 with `RU used: executed X, header 283,150`, X says what is missing.
* **Update 14j: the validator's own TDH day lists (spec run 29) end to end.** `tdh-wallet-leaves-own-<day>.json` (days 20787..20791, the node's own `days/<day>.bin`; for 20787..20790 the wallet_root recomputes to the chain's, 20790: 11,196 wallets / 10,247 identities / sum identity_final 2,214,902,333 = the item total) now replaces the Ethereum-derived data of its day in two places: `WalletLeaves::load` (the rating / vote scans' `cap::cap`, no "unverified" note) and `TdhTables::apply_own_leaves` (the account-weight table: weight = the `identity_final` of the account's wallet leaf, an account without a leaf weighs 0, `total_tdh` = one `identity_final` per cid). Checked against the derived tables on the files: equal everywhere except the residual accounts (day 20789: 0x43716e58.. 96,970 -> 95,013; day 20790: 97,338 -> 95,381, exactly what the inferred workaround set) and two more accounts of day 20790 that the derived table had merged (0x0871e687.. 45,546 -> 5,338 and 0x51360d99.. 45,546 -> 40,208, which is a plausible cause of the 52,068 divergence). The residual workarounds stay in the code but cannot apply on top of an own list (their derived value no longer matches). `execute` prints `own_leaves: ...` per replaced day. Files are looked up in the data folder and `testdata/consensus`; the own files must be copied next to the other spec data.

## Update 14l: 52,068 probe, forced roster-scan pace (diagnostic)

Run33 shows the 10 `0c12` rewrites at 52,068 are vote touches (t2 only, indexes 4,28,38,...) plus ONE scan row (the highest index, day-20790 weight): the scan pace there is n = 1 because the settlement walk is still running (V13.2). The spec has no rule that gives the touched rows day-20790 weights at 52,068; the snapshot-53358 weights are the end of the roll. The open question is the pace (and so how many rows get day-20790 weights): `EXEC_SCAN_PACE_H=52068 EXEC_SCAN_PACE=<n>` forces n for that block only; try n = 0..=120 with the existing EXEC_TRY noop variant and compare with the header root.
## Update 14k: POLICY_SET v2 (bare tx, op 0x105 version 2) [INF]

Real tx at block 54,114 (`testdata/tx-54114.hex`) and the real 244-byte `0109|account` row in snapshot 55057 (`testdata/row-0109-v2-55057.hex`): the v2 body encodes to the row byte for byte (`tests/policy_v2.rs`). Row: header `0109 0002`, policy, u128 daily limit, u16 recovery delay days, u8 solo stop, pending none, u64 seq (0 on creation), 13 zero bytes.

[INF] items a Mac replay at 54,114 decides:
- RU: the header says 294,100. Fitted base 176,300 = 294,100 - 90,000 (role-0 secp256k1) - 10,700 (bytes) - 50 x (64+34+244). The role-6 (64 B) signature is assumed uncharged and unverified; if it is charged 20,000 the base is 156,300.
- the 13-byte zero tail and `Policy::check` on v2 (not applied) are taken from the single real row.
- an existing 0109 row (change of a v2 policy) and a principal-bound v2 are named Gaps; RECOVERY_START v2 stays a Gap.
- Prefetch: 0109 of the actor.

## Update 14m: IDENTITY_MERGE 0x113 (rule 10, block 54,963) [INF]

Wire (embedded op schema): `from` bytes32, `keepHandle` u8, `maxUnits` u16 (48); signatures (role 0, 65 B) and (role 5, 65 B); the role-5 signature recovers, over the same txId digest, to the source principal's wallet (checked on the real tx; `tests/merge_113.rs`). maxWork 4,077,500 follows the wallet's maxUnits and is not checked.

Effects, from the run-32 snapshot diff (no commit exists): source 0101 60 -> 92 B (status 4, `merged_into` = signer principal); destination 0101 67 -> 99 B (`merged_from` + source); `0102|A` -> destination, via 5, cid zero, bound_cycle = Meta cycle (0x5137), index 1; 0103 and 010a move; 0117 +2 changes (remove kind 2, bind kind 1), wallets net 0 (matches the diff: 0117 changes +6 / wallets +4 over the five bindings of the interval). Order of the two log appends, the kind-5 number rows (bind assigns one for the destination), and no 0114 row are [INF].

`011c` (new family between 53358 and 55057, one row, key 2 B, value two u64 words 1 and 1) is written by the merge as (1, 1): [INF], the only merge of the interval; `0118|0x5137` is the existing day-roll membership snapshot (`membership_day`: its value is the 0117 head at the block before the day's first block, 54,902), not a merge effect.

Work: RU 527,400 = op work + 90,000 + 50 x (handler growth 857 B + envelope 0202 114 B). `base_op_work(0x113, rule >= 10)` = 388,850 is the fitted rest [INF]; it assumes the signer already has its 0904 marker and that 011c is written (without 011c the fit would be 393,150). A Mac replay at 54,963 decides: the RU (header 527,400), the root, and whether 011c belongs here. Gaps kept: several wallets, handle kept, other principal states, a full destination, an existing 011c, the stepped merge 0x114.

## Update 14n: 52,068 probe knobs and sweep script (diagnostic only, no default change)

On top of `EXEC_SCAN_PACE_H=<h> EXEC_SCAN_PACE=<n>` (14l), these knobs act only in the block named by `EXEC_SCAN_PACE_H`: `EXEC_ROLL_SPENT_DELTA` / `EXEC_BIND_SPENT_DELTA` (signed, added to the day-roll / bindings work the roster-scan pace and the later budgets see), `EXEC_WALK_DONE=1` (the settlement walk's work is left out of the scan budget, as if the walk ended in that block), `EXEC_APPLY_SLIP=0|1` (force the daily-apply `run_queue` slip off / on). `scripts/probe_52068.sh` runs one replay per tuple (`EXEC_CMD` = your replay command line, plus the `EXEC_TRY` noop variant) and prints a table and the matching tuple, if any (`TRY noop MATCH` = derived root equals the header root 2403a1ff...). Each tuple is a full replay: narrow `PACES`, `SLIPS`, `WALKS`, `ROLLD`, `BINDD` for a first pass.

## Update 14o: 52,068, the vote-credit rewrite (probe variant)

Spec V101.5 / EXECUTOR-RULE10 16: block 52,068 is 9 vote-credit rewrites (t2 = the slot start; weight / last day unchanged) and 1 scan step, and the roll model equals real state; the executor-side cause is open. The executor's vote touch (V11.6, `state_predict`) sets only t_last on the 0c12 row and its 0c15. `EXEC_CREDIT_REFRESH=1|2|3` (only in the block named by `EXEC_SCAN_PACE_H`; default off) makes the touch also write the applied day's weight (and 0c15's weight word) and/or the applied day as the row's last day, the spec's variant (14 item 5). `scripts/probe_52068.sh` sweeps it as `CREDS` (default `- 1 2 3`). Evidence against it in data: the 37,882..37,889 scan blocks (V13.2) match with the plain touch; so the likelier outcome is a different cause (other families written at 52,068: 0a06 x15, 0c10, 0c1a, 0c19, 0901 x115), and the sweep says which.

## Update 14p: 52,068, run35 and the roll-pass toggles (probe)

Run35: the intermediate t2 / weight of the 9 touched rows is not observable (no kept commit between 49,502 and 53,359; the snapshot-53,358 values are after the whole day-20790 scan and thousands of later credits), so no vote-credit rule can be fitted to them; the credit variants (14o) gave no match. What is special in the block, from the `[day-roll]` lines: walk + bindings already use 2,020,500 of the 2,000,000 system budget and the vote scan still takes its first step (a job for one voter, mode 1, num 6,418,819, den 15,192,050, compute 54,100), which also writes 0611, 0612 (and the day-roll families around them). Hypotheses as knobs (block of `EXEC_SCAN_PACE_H` only, default off): `EXEC_ROLL_OFF=1` (no roll pass at all), `EXEC_VOTE_SCAN_OFF=1` (no vote scan: the scan starts later), `EXEC_VOTE_FIRST_FREE=0` (the vote scan's first step is not forced on an exhausted budget). `scripts/probe_52068.sh` axis `ROLLS` (default `- roll_off vote_off vote_nofirst`). All [INF] until a Mac replay matches.

## Update 14q: the executor level never stops at a mismatch (re-anchor, failures list, purple)

Watcher side (`light::exec_check`, `watcher_status`, `dashboard`). A block whose re-executed state root (or transaction results) differs from the header's is no longer a stop:

1. **Recorded.** `<data-dir>/light/exec-failures.json` (`{"failures": [...]}`, public data only: height, kind `state_root_mismatch` / `tx_results_mismatch`, the technical reason, a plain sentence, the predicted and the header root, the families the executor wrote in that block as a hint (`first_family` stays null: without the real commit the first differing family is not known), the anchor height, the time). `GET /api/failures` serves the list and the skipped ranges; `/api/status` carries `exec_failures` (count, open, the first five) and `light.exec.failures` / `light.exec.matched_ranges`.
2. **Skipped, then re-anchored on the chain's own state.** The store is no longer a chain state, so the executor skips the blocks behind the failure (`ExecOutcome::Skip`, unsupported) until a kept snapshot above the failed height exists (`<home>/kept-snapshots/<height>/state.snap.gz` + `exec-resume.json`, written by `meme-node seed-kept` from a state snapshot, e.g. 53,358 and 55,057, or by the watcher itself every 2,880 matched blocks). The lowest one above the failure and not above the tip is used (`ExecCheck::try_reanchor`): the store is replaced by the snapshot, the failure gets its `anchor_height`, and the node catches the executor up to the tip from `recent/`, the local raw store and the peer, as after a restart. The next block must build on the snapshot's block root, else the executor halts as for any wrong pre-state (so a snapshot of another chain is refused by the chain itself). A store that was marked diverged on disk (`exec-diverged.json`) is re-anchored the same way at the next start when a snapshot above the failure exists; without one the executor level stays off as before. If no snapshot exists yet, every block is skipped and the executor retries on each block and on each catch-up call, so a snapshot that appears later is picked up. Peer state sync is not wired (the light node has no state-sync request).
3. **Colours.** Per block: green (re-executed and matched; `green-ranges.json` holds several ranges now, fed by `light.exec.matched_ranges`), orange (checked except the ledger), red (failed our checks, unchanged), **purple** (the ledger check was skipped because the checker's ledger did not match an earlier block: from the failed block up to its anchor, or to the tip while it waits). Green wins over purple; purple over orange. `/api/day` cells use `p`, the day object has `purple` and `skipped` (ranges with the plain reason), the day summaries (`days`) carry `purple`, and the page has a purple legend entry, a day state and a click text ("the ledger check was skipped ... the checker's ledger for this block differs from the network's ... it continues from the next saved state snapshot above it"). A failures card lists the count and the first five.
4. Kept snapshots are written again after a re-anchor (the guard is "behind a failed block", not "ever mismatched").

Only mismatches continue: an unsupported rule, op or missing table still halts the executor level as before (`rules_the_executor_lacks_make_the_block_partial`); making those re-anchorable too is a small change in `step` (call `fail` instead of `halt`). Tests: `tests/light_exec_continue.rs` (synthetic mismatch, skip, re-anchor at the snapshot's block and below the current block, match after it) and `watcher_status::tests::blocks_skipped_behind_a_failed_block_...` (purple, green after the anchor, open-ended range, counts, /api/failures).

### 14q addendum: unsupported cases also continue

An unsupported rule, op or Gap (header rule above the executor's, the rule-6 import window, an unreadable body, a missing TDH table, a predict `Unsupported`/`InvalidTx` or Gap such as the 54,114 RU mismatch or 0x114, a panic) no longer halts the executor. It calls the same failure path as a mismatch: an entry of kind `unsupported` in `exec-failures.json` (plain-language reason), the blocks behind it go purple, and the executor re-anchors on the next kept snapshot above it. The verifier still reports the block as partially verified once, when the failure is recorded. Only structural problems still halt: a height gap, a wrong parent / pre-state not on this chain, a store error, a closed store, a failed re-anchor.

## Update 14r: re-anchor without a new block; the tip fork after a restart

1. Re-anchoring used to be tried only inside `step()`, when a new block arrived. A failure met while the executor caught up from local blocks (or a refetch) with the verifier stalled left it purple forever even though kept snapshots above it existed. Now `LightNode::exec_tick` (every follower poll, and from the local catch-up pump) and the end of every catch-up stop re-anchor on the lowest kept snapshot above the failure that is at or below the verifier's tip, then replay from the anchor to the tip from `recent/`, the local raw store and the peer. `ExecCheck::can_reanchor` tells whether that is possible. Test: `a_failure_with_a_kept_snapshot_above_it_re_anchors_without_a_new_block`.
2. The fork-at-tip rollback of #150 needs an in-memory verifier checkpoint at or below the common block. After a restart the ring held only the checkpoint at the node's tip, so a competing block one below the tip had none (error "no in-memory checkpoint at or below height ..."), and the node stalled. [INF: the real stall at 55,830 is this shape; the Mac log line "not switching branch" will confirm.] Fixes: the ring is denser (every 8 blocks, 6 kept), every 16th entry is written to `light/ring/<height>.json` (4 kept) and loaded at the next start (never above the resume point), files above a rolled-back point are deleted; the probe asks the peer for up to 6 batches of 32 blocks until the run contains the network's block above our tip; the reason a switch was refused is shown in `/api/status` `fork_stall`; an executor that ran past the common block is reseeded from the NEWEST kept snapshot at or below it (its earlier blocks were already checked). Test: `a_losing_tip_is_switched_even_right_after_a_restart`.
3. A node that is stalled NOW has no ring files yet (they appear after the first 16 blocks of the new build). If its resume checkpoint is the tip itself the switch still has nothing to go back to; the fork_stall text then names the missing checkpoint, and the one recovery is a verifier resync (delete `light/checkpoint.json`, as in the roster-queue message).

## Update 14s: seeded snapshots lack the later day rosters; offline ring checkpoint for a stuck fork

1. **53,359 and 55,058 (first block after a `seed-kept` anchor) [INF, from the code; no real write set for those heights is in the spec data, so the comparison with the real commit has to be a Mac run].** Both blocks write only 0a05, 0c10 and 0c11 in our prediction. Those are exactly the families `predict` emits before the vote loop; when a vote's day has no roster in the executor's `rosters`/`dw` maps, `state_predict` returns early (`out_without_participation`) and every later family (0911, 0c12, 0c19, 0a06/0a07, ...) is silently missing, so the root differs. A `seed-kept` resume holds only the rosters the data folder has (`day-rosters.txt` up to 20784, `roster-current-<day>.json` for 20785..=20790 when present; none for 20790/20791 in the committed spec data), while the 49,502 seed was written by `execute --save-resume`, which derives the rosters on the way. 55,057 is in day 20791 (rule 10 from block 54,903, slot 59,040), 53,358 in day 20790. Fix: (a) the verifier's roster feed already holds the chain-confirmed roster of each recent day (every vote field x equals its root; exact key ids, weights and active weights); `ExecCheck::offer_roster` takes them for the days it lacks, from `LightVerifier::exec_step` and from every catch-up path (`LightNode::offer_rosters`); (b) a vote of a day without a roster is now a named unsupported failure ("The checker is missing the validator roster of day N", purple), not a bogus root mismatch. Test `a_vote_of_a_day_without_a_roster_is_a_named_gap_until_the_roster_is_offered`. The part not testable here: that the feed's rosters are what the executor needs for the day (same key ids and weights; `act` = the active weight). If 53,359 / 55,058 still fail after this, the next candidates are the accumulators and `parent_slot` (taken as the highest 0a06 slot, as `execute` does).
2. **Stuck fork with only the tip checkpoint.** `meme-node light-ring --data <export> --light <home>/light --to 55057` (watcher stopped) replays the canonical blocks 0..=to of the chain export (the folder `seed-kept` reads, so the Mac has it up to 55,057) through a throw-away light node with all the live checks, writes the verifier state at `to` to `light/ring/<to>.json` after checking that its header log is the beginning of the live `headers.log`, and deletes its scratch folder. Restart the watcher: it loads the ring file, `fork_resolve` goes back to `to`, the blocks 55,058.. are fetched from the network and verified again, and the executor is reseeded from the newest kept snapshot at or below `to` (55,057). No network is used by the tool; its cost is a full verification of the chain up to `to` (CPU, not hours of fetching). Needs block 0 in the export's body chunks [INF: not checked on the Mac export]; without it the tool says which block is missing and nothing is written. Cheaper options considered and rejected as unsafe: undoing the tip block from the tip checkpoint (the vote de-duplication window, FFG tallies and roster-feed queue include its effects), and verifying the competing block on the tip state.

## Update 14t: export records, `light-ring` dry run, the parent slot of a seeded snapshot

1. **Export record format [verified on all 55,058 canonical records 0..=55,057 of the spec's `bodies-all/`].** The export's `body` is `body_len` bytes read from just after the `4102` tag, so it is the real body plus the first 2 bytes beyond the message (genesis: `0001000000003ed8` = the 6-byte body `000100000000` + `3ed8`). The header's `body_len` counts tag + body. `BlockMessage::from_export` strips them (a body already `body_len - 2` bytes is taken as is); every record then parses, round-trips through `BlockMessage::parse` and matches its header's body root (0 bad of 55,058; all headers are 464 bytes). Records may repeat a height (non-canonical siblings: 5,055 records for 5,000 heights in the first chunk); `for_each_canonical` keeps the canonical one only. Test `the_real_genesis_export_record_becomes_the_genesis_block` (the real block-0 record).
2. **`light-ring` dry run on the export alone.** `meme-node light-ring --data spec/data --light <empty> --to 55057` verified blocks 0..=55,057 with every live check (no block refused), in about 6 minutes on one core (31 s for 0..=4999); it stopped only at the last step (no live `headers.log` to compare with), as designed.
3. **Parent slot.** `seed_kept_from_snapshot` took the parent slot as the highest `0a06` key of the state. `predict` writes only 0a05, 0c10 and 0c11 when the parent slot is unknown (all checkpoint / fee-share / FFG / vote families are inside `if let Some(ps) = cx.parent_slot`), which is the write set of the failed 53,359 and 55,058 [INF: a snapshot without `0a06` rows is the likely reason]. The slot is now the slot of the snapshot block's own header (exact); an executor whose resume has no parent slot reports a named unsupported gap instead of a root mismatch. The fields of `exec-resume.json` and what `seed-kept` does with each: `height`, `block_root`, `state_root` (header of block S, exact); `th`, `td`, `b32` (every canonical block 1..=S folded, exact); `parent_slot` (header slot, exact now); `rosters` / `dw` (days of the data folder only; the rest from `--rosters-from <exec-resume.json>`, accepted only when key count and total weight equal the snapshot's `0c17[day]` N and W, else dropped and named). Of these only `parent_slot` and the vote-day rosters can change which families are written; the accumulators change the root through the `txh`/`tdh`/`b80` words, not the write set.

## Update 14u: rosters from the chain folder, the roster-seeded run, and the 54,114 probe

1. **`lists/roster` [format read from the spec's `rosters/*.ce`, 203 files, days <= 20784].** A file is `5307 0001`, day u32 (at 4), the roster root (8..40, the file name's hash), key count u32 (40), then 152-byte records (key id 0..32, public key 32..80, 32 bytes at 80..112 that are not the leaf hash, weight u64 at 112..120, 32 more bytes) and a 32-byte tail. On day 20784 the weights equal `roster-current-20784.json` (301 of 303 common keys; the rest drifted). The file has NO account, `first` or `active`. `seed-kept --rosters-from-chain <chain dir>` (read only; opens only `<chain>/lists/roster/`) takes, for every day the snapshot has a `0c17` record for and nothing else supplied, the file whose root equals the record's root, with key count and total weight equal to N and W. `first` = the key's account (0c13 of the snapshot) is not an account of the previous day's roster; `active` = not first and the account's t_last (0c12 of the snapshot) is within 24 h before the 22:00 fix. They are checked against the record's F and X: equal = "flags exact", else the note says APPROXIMATE [INF] (the snapshot is later than the fix, so t_last may have moved). The active weights feed the FFG tally and vote credits.
2. **Parent slot of `execute --snapshot`** was the highest 0a06 key as well: it now takes the slot of the snapshot's block from `canonical-chain.txt` (exact). `EXEC_ROSTERS_FROM=<exec-resume.json>[,..]` and `EXEC_ROSTERS_CHAIN=<chain dir>` give `execute` the same roster sources as `seed-kept`.
3. **54,114 (POLICY_SET v2, state_root_mismatch, executed 1bb097df vs header e6442ff3) [INF].** The run got past `tx_header_check`, so bytes, RU and the results root equal the header: the RU base 176,300 is NOT the cause (it was fitted to make exactly that check pass, and a wrong RU would have failed it as `tx_results_mismatch`, not as a root mismatch). The 0109 row is not the cause either as far as the data shows: `tests/policy_v2.rs` encodes the body to the real 244-byte row byte for byte, and the row at 55,057 has seq 0 (not rewritten since). The fee (5,641,600,000,000,000 = 585 x 1.6e12 + 294,100 x 1.6e10, from the run32 tx numbers) and the decrease branch of the fee market (RU 294,100 < target 10,000,000) are the same arithmetic as the transfer blocks that matched. What is left is a write the handler makes that we do not (or one we make that it does not): the snapshot diff of run32 shows only the 0109 row (family 0 -> 1) for this block among the gap blocks, so a no-op rewrite, the second signer (role 6, 64 bytes: unverified and uncharged here) or an ordering inside the registration trie are the candidates. Two probes decide it, no new model knobs: `EXEC_OPS_DUMP_H=54114 EXEC_OPS_DUMP=<file>` (both `execute` and the watcher's checker) writes our write set of that block, and `meme-node ops-vs-snapshot --ops <file> --snapshot <55057 snapshot>` prints per op `same / DIFFERENT / absent`; rows that only this block touches (0109 of the signer, its nonce / marker) are decisive: a DIFFERENT there names the row, all `same` means the real block writes something we do not write.
4. **Roster-seeded run, exact commands** (Mac, read only on chain/): `meme-node seed-kept --data <spec data> --snapshot ~/.meme-watcher/kept-snapshots/53358/state.snap.gz --kept <new kept folder> --rosters-from <old exec-resume.json> --rosters-from-chain <validator data>/chain` (same for 55057), read the printed roster notes (each day says exact or approximate), move the `<kept>/53358` and `<kept>/55057` folders over the old ones. CLI replay with the dump: `EXEC_ROSTERS_FROM=<old exec-resume.json> EXEC_ROSTERS_CHAIN=<validator data>/chain EXEC_OPS_DUMP_H=54114 EXEC_OPS_DUMP=/tmp/ops-54114.jsonl meme-node execute --data <spec data> --snapshot ~/.meme-watcher/kept-snapshots/53358/state.snap.gz --from 53358 --to 54114 --state-dir <new dir> -v`, then `meme-node ops-vs-snapshot --ops /tmp/ops-54114.jsonl --snapshot ~/.meme-watcher/kept-snapshots/55057/state.snap.gz`.

## Update 14v: either chain layout, a day without a 0c17, and what the 54,114 ops-vs-snapshot says

1. **`--rosters-from-chain` / `EXEC_ROSTERS_CHAIN`** accept the validator's `chain/<id>` folder (holds `lists/roster`) or the bare `chain/` (every `chain/<id>/lists/roster` below it is read; only those folders are opened).
2. **A day roster for a day the snapshot has no `0c17` for** (day 20791 in the 53,358 / 55,057 snapshots) is taken from its `lists/roster` file. Check, best first: (a) the file's root equals the field x of the votes of that day in the canonical block bodies (`seed-kept`: the last 20,000 blocks up to the snapshot; `execute`: the blocks it replays), and a file whose root no vote names is refused and named; (b) the root is recomputed from the derived leaves (`roster_derive`, accounts from 0c13, first / active from the snapshot) and compared with that vote root: equal = "flags exact", else APPROXIMATE [INF]; (c) with no vote of that day in the blocks scanned, the roster is taken and named UNVERIFIED: the state root of the first block that uses it is the check. N and W come from the file itself (key count, weight sum). Test: `seed_kept_takes_the_parent_slot_from_the_header_and_validates_borrowed_rosters` (both layouts, the no-0c17 day).
3. **54,114, run37 ops-vs-snapshot (21 write ops against the 55,057 snapshot) [INF, from the spec data]:**
   - 12 absent are expected, not a defect. 0a06 x10 (60 B): the fee-share window is rewritten every block and entries older than (eb-1)*8 slots are deleted, so rows written at 54,114 are gone from 55,057 (943 blocks later). 0911 (24 B) and 0912 (60 B) are per-day participation rows: 0912 is deleted at settlement of its day and 0911 is pruned with the day roll, both before 55,057. Absent therefore means written then deleted; it says nothing about correctness.
   - 4 same (0109, 0202, 0a05 x2): the signer's policy row, its account word and the two checkpoints match, which is the part this transaction owns.
   - 5 DIFFERENT are rows that later blocks rewrite (0a07 byte 10, 0c10 byte 4, 0c11 byte 4: counters / slot fields advanced by 943 blocks). The two 0901 rows differ at bytes 12 and 13 of the 20-byte value: layout is 4-byte tag + u128 balance big-endian, so bytes 12..13 are bytes 8..9 of the 16-byte balance (weights 2^56 and 2^48, i.e. 2.8e14 to 7e16: fee scale, [corrected in 14w]), not count / nonce / slot fields. A balance moves with every later fee, so this does not separate right from wrong. What would change them for a policy-set tx is the fee charged (5,641,600,000,000,000) and its split between payer, pool and burn; a wrong split would show as a difference of about 5.6e15, which is byte 11..12 (see 14w: the first-differing-byte argument is weak).
   - No corrected rule or probe knob follows: nothing in the 21 ops is decisive. [INF] The remaining candidate is a write the real handler makes that we do not (the 0117 membership log: head b32, changes u64, wallets u32; or the bound principal's 0101 row counters), which the ops dump cannot show because it lists only our writes.
   - Decisive data to extract (public, from the two snapshots): `0117` and the bound principal P0's `0101` row at 53,358 and 55,057, and any row that differs between those two snapshots and is in none of our ops.

## Update 14w: day-20791 roster notes and sources for the Watcher; 54,114 with the run38 rows

1. **Why seed-kept printed no chain-roster note [INF: the Mac folder is not readable here].** The note lines were only written for a day a file was accepted for; a file skipped for its format (magic, length) and a day nothing was found for printed nothing, which is exactly "no note". `rosters_from_chain` now prints one line for the folder (folders scanned, file count), one for every file it ignores (bytes, first 4 bytes, why), and one `day D: candidate (0c17 record: yes/no, votes naming a root: n, files: n): taken / NOT taken: reason` for every day that is needed (a 0c17 record, a vote of that day) or has a file. If the Mac's files are not the `5307 0001` record format the first lines say so. Test: the Mac layout (`chain/<id>/lists/roster/` with seven day files) in `seed_kept_takes_the_parent_slot_...`.
2. **Re-anchor dropped offered rosters [INF, found while tracing]. ** `ExecCheck::try_reanchor` replaced `rosters` / `dw` by those of the kept snapshot's resume, so a roster the feed or the folder had supplied before the re-anchor (day 20791) was gone when the first block after the anchor was executed; the next `offer_rosters` only came with the next tick. A roster the snapshot's resume lacks is now kept across the re-anchor.
3. **How the Watcher gets a missing day roster without the validator folder (default path):** the roster feed derives every day by rule from the blocks the Watcher verifies and uses it only once the votes' x confirm it; its only outside input is the day's TDH table. The feed now also builds a day table from wallet-leaf lists in `light/` (`tdh-wallet-leaves-own-<day>.json`, the validator's `days/<day>.bin` as published in the spec repo, or `tdh-wallet-leaves-<day>.json`; weight = the leaf's `identity_final`, the same table the executor uses), exactly like `tdh-weights.txt` (bundled days are never replaced; an own list wins over a plain one; files are re-read only when they change). The executor takes the confirmed roster at open and in every catch-up and tick (`offer_rosters`, unchanged). A rebuild from the snapshot's 0c13 / 0c12 alone is not possible: the roster weights are the TDH of the applied day, which neither family holds (0c12 keeps the account's current weight, which later days overwrite). **Fallback:** `MEME_WATCHER_VALIDATOR_CHAIN=<chain dir>` (read only: only `lists/roster` is opened) lets the executor fill a missing day from the folder at open and then once a minute, checked as in `seed-kept` (0c17 root and N / W, or a vote's x of that day from `recent/`, else named UNVERIFIED); one log line per file and candidate day at the first scan. Test: `a_vote_of_a_day_without_a_roster_...` (offer from a folder), `wallet_leaf_lists_supply_a_day_table`.
4. **54,114 with the run38 rows [INF unless stated].**
   - **0117** (membership log, 48 B: head b32, changes u64, wallets u32): 53,358 changes 22,688 wallets 22,688; 55,057 changes 22,694 wallets 22,692. The diff between the snapshots holds 5 added and 1 removed 0103 / 010a pairs (a wallet joined / left): 5 + 1 = 6 changes and 5 - 1 = 4 wallets, exactly the movement of 0117 (and the new 0118 row, a membership checkpoint 22,691 / 22,691, sits between). So the log moved by the wallet joins of the other blocks and nothing is left over for the POLICY_SET: if it counted as a change the log would read 22,695. Our write set (no 0117 at 54,114) fits.
   - **0101 of the signer's principal** (ordinal 2285, 68 B) is byte-identical at both snapshots, so the POLICY_SET changes none of its counters (wallets 3 / grants 3 style words 0003 0003, flag 01).
   - **Rows only this block can explain:** none. The diff's added / removed rows are joins (0102, 0103, 010a, 0c12..0c15, 0c21, 0c24), the merge (0102 changed row, 011c {1,1}: one merge, one wallet moved, at 54,963), TDH delegation rows (0120..0122) and settlements; no row of the families a POLICY_SET touches (0109, 0904 of the signer, 0202) is in it besides the 0109 we already match.
   - **What the snapshot cannot see:** 12 of our 21 writes (0911, 0912, 0a06 x10) are deleted or rewritten before 55,057, and 0901 / 0a07 / 0c10 / 0c11 are rewritten by later blocks. An error in those values is invisible to every later snapshot [INF: the best remaining candidate is the value of the vote-day or fee-share rows of this block, or the 0901 split of its fee].
   - **Corrected reading of the 0901 bytes:** the u128 balance sits at bytes 4..20; a first difference at byte 12 / 13 is a difference of 2^56..2^48 (2.8e14 .. 7e16), the scale of fees, so it neither supports nor refutes the fee. `ops-vs-snapshot` now prints both balances and the difference for 0901 rows: for an account no later block touched, `snapshot - written` is exactly our error of this block; divided by 1.6e10 it is an RU difference, by 1.6e12 a byte difference [INF].
5. **New probes (all in `execute`'s EXEC_TRY family; the replay stops after the block):** `EXEC_TRY_FEE=<n>` (default 5641600000000000): each 0901 op moved by +-n and +-n/2, and n moved between every ordered pair of 0901 ops; `EXEC_TRY_ADOPT=<55057 snapshot>`: every subset of the written rows that differ from that snapshot gets the snapshot's value (a row nothing touched later holds its real value of this block; a MATCH names which rows we get wrong); `EXEC_TRY_EXTRA=<jsonl>`: lines `{"name":..,"ops":[[key_hex,value_hex|null]]}` ADDED to our write set, e.g. `{"name":"plus 011c","ops":[["011c","011c000100000000000000010000000000000001"]]}` (the 011c hypothesis). All print `TRY <name> MATCH` against the header's state root. Two replays (in parallel, each ~ 756 blocks from 53,358): (A) `EXEC_TRY_H=54114 EXEC_TRY=/dev/null EXEC_TRY_FEE=5641600000000000 EXEC_TRY_ADOPT=<55057 snapshot> EXEC_TRY_EXTRA=<file with the 011c line> meme-node execute ... --to 54114`; (B) `EXEC_TRY_H=54114 EXEC_TRY=/dev/null EXEC_TRY_SCAN=1` (remove / extra delete / put->delete). Tests: `the_fee_and_adopt_variants_are_built_from_the_write_set`.
