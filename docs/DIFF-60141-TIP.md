# Teacher-forced differential, blocks 60,141 to the tip (113,346): every block and rule where `meme-node execute` differs from the official executor

Generated (first run) and refreshed 2026-12-24 by `scripts/teacher_forced.sh` + `scripts/tf_summary.py` on the official source v0.31.18 (`tools/official-harness`) from the valid snapshot of block 60,140.
**This is difference-finding only. No day is verified by it.** (The run used the binary built just before the wallet-pending-change edit of the same PR; that edit touches no real block.) The official executor is the answer key; nothing here says our executor is right where the two agree beyond the rows compared.

## Result in one paragraph

Refreshed 2026-12-24 on main 0.3.52 (after the Ethereum input / delivery block-end steps, #241) plus the `ethItemAcc` / `outboxRoot` change of this branch. 53,206 blocks (60,141..=113,346, rules 11 to 19, 19 daily applies) were compared. The official harness reproduces **every one of the 53,206 header `state_root`s**.
Our executor, started on the official pre-state of each block, gives the same write set and RU as the official one in **52,989 blocks (99.59%)** and differs in **217 (0.41%)**: 156 with a different write set, 58 where it stops with `unsupported`, 3 `invalid block`. (Before the Ethereum steps: 45,071 equal, 8,135 different, 7,071 of them the EthInput / head rows.)
The differences group into **58 coarse cause labels / 92 exact row signatures**. No `block_end::UNCODED` guard was skipped in any block (`skipped_steps` is empty: nothing in the real chain reaches an uncoded block-end step).
The largest remaining groups: the roster-day vote-job day-roll rows (`0901 0916 091f 0920` and the `0910..0924` family sets, about 50 blocks; G1's area), the ops with write-set or RU differences (`0x609` 17, `0x102` 12, `0x10f` 21 in two signatures, `0x401` 10, `0x501`/`0x502` 21, `0x110`, `0x103`, `0x101`: each leaves `0901 / 0a06` fee rows or its own family), the pTDH grant scan with a book (23 blocks unsupported), the expiry-queue item kinds not modelled (6), ops with no handler (`0x801` 4, `0x1405 0x1407 0x1410 0x1411 0x1408 0x1001 0x140c` 1 to 2 each: G2) and a handful of one-off signature / envelope gaps. Caveat for a day estimate: a block that stops with `unsupported` shows only its first reason, so each of the 58 can hide further differences.
**Slot 11 against the header:** with the official writes applied, our commitment words (history list, `ethItemAcc` from the `itemLeaf`s our executor predicted, `outboxRoot`) equal the header `state_root` in **53,206 of 53,206** blocks. That is the first real-chain comparison of `ethInputRoot` (every head's events root is NO_EVENTS; the outbox list stays empty, so slot 15 is zero throughout). The BLS aggregate of the head items is shape-checked only (`block_end::eth::BLS_UNVERIFIED`, docs/EXECUTOR.md 16g). **This is difference-finding only; no day is verified by it.**
**Update 2026-12-25 (branch `claude/fix-merge4-*`, partial re-run, 80,448..=113,346 only; not a full refresh of the counts above, which still describe 0.3.52).** Teacher-forced from the official state of 80,447 and of 110,616, 32,900 blocks: `state_root` matched in all. Changes against main 0.3.62: IDENTITY_MERGE / MERGE_STEP with several wallets, handle and alias sources, the seat read and per-entry work (110,617, 110,668, 111,302, 111,328: write set and RU now equal); the pTDH grant scan with a book and `votes_first` ordering (`src/ptdh_scan.rs`; 22 of the 23 blocks 92,252-3, 95,128-30, 98,000, 100,868-70, 103,743-5, 106,609-11, 109,478-80, 112,351-3 now equal; 97,998 still differs, in vote-scan rows `0912..0916 0920`, the vote-credit family). SETTLEMENT_REQUEST 113,055 already matched RU on main. Still unsupported in that range: `0x801` (PR 252), `0x140c` at 95,033. Named gaps in the new scan: the recompute path (`dec > t`) and missing wallet leaves of the applied day. The counts of the full 60,141..113,346 range need a rerun with the official harness. **No day is verified by this.**
The machine-readable versions are `data/tf-counts-60141-tip.json` and `data/tf-blocks-60141-tip.tsv.gz`.

## How it works

1. **Official side** (`tools/official-harness`, `--continue --dump-all`): the official `build_block` runs each block 60,141.. from the official state after the previous block. Per block it writes the whole official write set (`TFOPS2` gzip stream: height, official root, header root, writes, the roster lists the block's 22:00 fix produced). A block whose official root differs from the header does not stop the run (none did).
2. **Ours** (`EXEC_TEACHER=<dump> EXEC_TEACHER_OUT=<jsonl> meme-node execute ...`, `src/teacher.rs`): for block N our executor predicts block N on the state **it holds, which is the official state after N-1**, compares our write set with the official one (rows that do not change the pre-state are dropped on both sides, so a write that changes nothing is not a difference), writes one JSON line, and then **applies the official writes**, not ours. Our roster lists (a side structure of the executor) are replaced by the official fix's list the same way. A difference, an `unsupported` or an error in block N therefore never hides block N+1.
   `EXEC_TEACHER_SKIP_UNCODED=1` makes the `block_end::UNCODED` guard (StandingPay, Pool, ...) list the step as skipped instead of stopping the block, so the rest of the block is still compared; the skipped steps then show as `only-official` rows (`skipped_steps` in the JSON line).
3. `scripts/tf_summary.py` turns the lines into the counts JSON, the per-block TSV and the tables below.

Inputs that had to be built (all public chain data or already-private files, nothing committed): the start state is `valid-60140.snap.gz` (our replay matches the real header root of every block 37,414..60,140); the **TDH wallet lists of days 20793..20811** were derived day by day (`tools/eth_days_fetch.py` for the Ethereum data, `scripts/derive_tdh_membership.py` with the identity membership
of the official state at the day's first slot, written by the harness `--members-days`); every one of the 19 reproduces the on-chain `TdhDailyApply` item exactly (`PASS (ITEM)`), and they are the lists the official run uses; the **handle-fixes file of rule 13**
(`handleFixes-9c1ab6f0...`, 52 bytes, one entry) was cut out of the archived 0.31.6 release binary by its keccak256 (the schedule names it; never run, bytes only; it stays in the private genesis folder, not in the repository). Without it the official executor stops at 66,391.

Not covered: BLS and network are stubbed (`AcceptAll`): a block whose BLS material would not verify is not detected; secp256k1 / Ed25519 / P-256 are the official ones. The commitment words are compared only as an informational count (see above): they use the official writes, so they test our history list, `ethItemAcc` and `outboxRoot`, not our write sets.

## Reproduce

```
cargo build --release                                       # meme-node (this branch)
CARGO_TARGET_DIR=/tmp/official-target cargo build --release --manifest-path <harness manifest>   # tools/official-harness, official source path in its Cargo.toml (docs/OFFICIAL-ANSWER-KEY.md)
export WORK=/tmp/tf TDH_DAYS="$(seq -s' ' 20787 20811)"      # wallet lists: own 20787..20791, derived 20792.. (data folder)
scripts/teacher_forced.sh official 113346                    # 53,206 blocks in about 6 minutes, 247 MB dump
EXEC_TEACHER_SKIP_UNCODED=1 scripts/teacher_forced.sh ours 113346   # about 27 minutes, 130 MB state dir, 280 MB RAM
scripts/teacher_forced.sh summary                            # counts.json, blocks.tsv.gz, tables
```

## Tables

blocks 60141..113346: 53206 compared; diff 156, invalid 3, ok 52989, unsupported 58
official root = header root: 53206/53206; our commitment words over the official writes = header root: 53206/53206 (informational; stale where a block's tx ids cannot be formed: 0 blocks); differing blocks (not ok): 217

| status | blocks |
|---|---|
| diff | 156 |
| invalid | 3 |
| ok | 52989 |
| unsupported | 58 |

| block kind | diff | invalid | ok | unsupported |
|---|---|---|---|---|
| tx block | 109 | 3 | 1009 | 29 |
| tx-less block | 47 | 0 | 51961 | 29 |
| day-roll (TdhDailyApply block) | 0 | 0 | 19 | 0 |

| rule | diff | invalid | ok | unsupported |
|---|---|---|---|---|
| 11 | 8 | 0 | 3371 | 0 |
| 12 | 6 | 0 | 2862 | 3 |
| 13 | 4 | 0 | 2856 | 5 |
| 14 | 4 | 0 | 2863 | 4 |
| 15 | 4 | 0 | 2869 | 1 |
| 16 | 30 | 0 | 14319 | 1 |
| 17 | 16 | 3 | 5715 | 5 |
| 18 | 55 | 0 | 11405 | 22 |
| 19 | 29 | 0 | 6729 | 17 |

| op type (blocks holding it) | diff | invalid | ok | unsupported |
|---|---|---|---|---|
| (no tx) | 47 | 0 | 51980 | 29 |
| 0x606 | 7 | 0 | 279 | 1 |
| 0x701 | 4 | 0 | 232 | 3 |
| 0x901 | 2 | 0 | 205 | 1 |
| 0x102 | 13 | 0 | 78 | 0 |
| 0x101 | 4 | 0 | 53 | 0 |
| 0x604 | 0 | 0 | 41 | 0 |
| 0x301 | 0 | 0 | 32 | 0 |
| 0x605 | 0 | 0 | 26 | 0 |
| 0x10f | 21 | 0 | 0 | 0 |
| 0x903 | 0 | 0 | 20 | 0 |
| 0x609 | 17 | 0 | 0 | 2 |
| 0x103 | 4 | 0 | 11 | 0 |
| 0x131 | 0 | 0 | 14 | 0 |
| 0x502 | 13 | 0 | 0 | 0 |
| 0x120 | 0 | 0 | 10 | 0 |
| 0x401 | 10 | 0 | 0 | 0 |
| 0x501 | 8 | 0 | 0 | 0 |
| 0x105 | 0 | 0 | 4 | 2 |
| 0x110 | 4 | 0 | 0 | 0 |
| 0x801 | 0 | 0 | 0 | 4 |
| 0x121 | 0 | 3 | 0 | 0 |
| 0x1004 | 0 | 0 | 2 | 0 |
| 0x1009 | 0 | 0 | 2 | 0 |
| 0x1005 | 0 | 0 | 2 | 0 |
| 0x1405 | 0 | 0 | 0 | 2 |
| 0x1407 | 0 | 0 | 0 | 2 |
| 0x1411 | 0 | 0 | 0 | 2 |
| 0x1410 | 0 | 0 | 0 | 2 |
| 0x124 | 0 | 0 | 2 | 0 |
| 0x607 | 2 | 0 | 0 | 0 |
| 0x608 | 0 | 0 | 0 | 2 |
| 0x113 | 0 | 0 | 0 | 2 |
| 0x114 | 0 | 0 | 0 | 2 |
| 0x1001 | 0 | 0 | 0 | 1 |
| 0x1408 | 0 | 0 | 0 | 1 |
| 0xa01 | 0 | 0 | 1 | 0 |
| 0x611 | 0 | 0 | 1 | 0 |
| 0x130 | 0 | 0 | 1 | 0 |
| 0x610 | 0 | 0 | 1 | 0 |
| 0x603 | 0 | 0 | 1 | 0 |
| 0x1401 | 0 | 0 | 1 | 0 |
| 0x140c | 0 | 0 | 0 | 1 |

| differing row family | blocks |
|---|---|
| 0901 | 181 |
| 0a06 | 152 |
| 0912 | 70 |
| 0916 | 64 |
| 0911 | 61 |
| 0a07 | 61 |
| 0c10 | 61 |
| 0c11 | 61 |
| 0c12 | 57 |
| 0c15 | 57 |
| 0c19 | 56 |
| 0c1a | 56 |
| 0920 | 56 |
| 0913 | 39 |
| 0003 | 34 |
| 0004 | 34 |
| 0005 | 34 |
| 0910 | 34 |
| 0202 | 32 |
| 0902 | 31 |
| 0d07 | 31 |
| 0d0a | 31 |
| 0d0b | 31 |
| 0923 | 28 |
| 0924 | 28 |
| 0102 | 27 |
| 091f | 27 |
| 0922 | 27 |
| 0708 | 26 |
| 081b | 26 |
| 0c16 | 24 |
| 060a | 21 |
| 0101 | 19 |
| 1101 | 19 |
| 1102 | 19 |
| 0816 | 19 |
| 0c18 | 18 |
| 0501 | 18 |
| 0c13 | 16 |
| 0103 | 16 |
| 010a | 16 |
| 0117 | 16 |
| 1104 | 16 |
| 011d | 14 |
| 011e | 14 |
| 0612 | 13 |
| 0502 | 13 |
| 0c14 | 12 |
| 0914 | 11 |
| 0915 | 10 |
| 0c21 | 10 |
| 0c24 | 10 |
| 0917 | 8 |
| 0607 | 8 |
| 0609 | 8 |
| 060e | 8 |
| 0403 | 8 |
| 010d | 8 |
| 091d | 7 |
| 091e | 7 |
| 0701 | 7 |
| 0702 | 7 |
| 0703 | 7 |
| 0706 | 7 |
| 0904 | 7 |
| 1703 | 6 |
| 0603 | 6 |
| 0704 | 6 |
| 060b | 6 |
| 0c17 | 5 |
| 0e0d | 5 |
| 0e0e | 5 |
| 0810 | 5 |
| 0811 | 5 |
| 0812 | 5 |
| 0813 | 5 |
| 0818 | 5 |
| 0819 | 5 |
| 0d0c | 5 |
| 081a | 4 |
| 0113 | 4 |
| 1702 | 3 |
| 0105 | 3 |
| 0e0f | 3 |
| 0e10 | 3 |
| 1710 | 3 |
| 060f | 3 |
| 0120 | 3 |
| 0121 | 3 |
| 0122 | 3 |
| 0118 | 3 |
| 0d05 | 3 |
| 0d06 | 3 |
| 0b15 | 3 |
| 0b16 | 3 |
| 0109 | 2 |
| 1712 | 2 |
| 1715 | 2 |
| 1711 | 2 |
| 0601 | 2 |
| 0605 | 2 |
| 0610 | 2 |
| 0e01 | 2 |
| 0e05 | 2 |
| 0e11 | 2 |
| 060c | 2 |
| 0201 | 2 |
| 0301 | 2 |
| 0613 | 2 |
| 0707 | 2 |
| 0104 | 2 |
| 1201 | 1 |
| 013c | 1 |
| 1704 | 1 |
| 1716 | 1 |
| 1717 | 1 |
| 0709 | 1 |
| 0928 | 1 |
| 1705 | 1 |
| 1706 | 1 |
| 0705 | 1 |
| 0604 | 1 |

### Blocks where our executor says unsupported / invalid / error

* `unsupported: op #x# (no such op) [official rule # base work # RU, no handler here]`: 15 blocks (63536, 65021, 66689, 66696, 66704, 66734, 66739, 71626, 71712, 71734, 90999, 93097, ... (15 ranges))
* `unsupported: pTDH grant scan / settle (rule #): a grant scan is under way; only the empty-book steps are modelled (no grant exists: no # / #`: 15 blocks (92253, 95129-95130, 97999-98000, 100869-100870, 103744-103745, 106610-106611, 109479-109480, 112352-112353)
* `unsupported: pTDH grant scan / settle (rule #): a grant scan would start with grants on the book; only the empty-book steps are modelled (no`: 8 blocks (92252, 95128, 97998, 100868, 103743, 106609, 109478, 112351)
* `unsupported: expiry queue: item kind #x# is due and its effect is not modelled here (items::run_item_at)`: 6 blocks (95090, 103705-103707, 106572-106573)
* `invalid block: Op::check rejected the DELEGATION_REVOKE (code #x#, detail #x#)`: 3 blocks (94401, 94417, 94513)
* `unsupported: gap in SETTLEMENT_REQUEST: #x# settle_step with entries: the scoring loop (exec::result score / keep_winner, the # order) is de`: 2 blocks (71549, 113055)
* `unsupported: gap in POLL_BALLOT_SET: #x#: the node's held TDH day lists for the poll's snapshot day are not available (hooks.tdh_held); the `: 2 blocks (104726, 105027)
* `unsupported: session key uses a nonce lane for the first time (# absent): whether the envelope's nonce::set_next bumps #.lanesUsed (and any `: 2 blocks (105980, 106079)
* `unsupported: IDENTITY_MERGE with a signature list other than (role # wallet key, role # consent) of two #-byte signatures`: 2 blocks (110617, 111302)
* `unsupported: gap in IDENTITY_MERGE_STEP: rule-# stepped identity merge: the handler's state writes, base work and numeric result codes are n`: 2 blocks (110668, 111328)
* `unsupported: gap in POLICY_SET: POLICY_SET on a principal with no # record (error exit not decoded)`: 1 blocks (64977)
* `unsupported: BALANCE_TRANSFER of a principal-bound tx (kind-# holder, policy term, auth)`: 1 blocks (73601)
* `unsupported: gap in RATING_SET: RATING_SET while a # reduction job exists: the scan::reducing / merging predicate of rating::set is not deco`: 1 blocks (83674)
* `unsupported: POLICY_SET v# with a signature list other than one #-byte signature: entries (role, keyType, sig len) [(#, #, #), (#, #, #), (#`: 1 blocks (102874)

### Cause labels (coarse): 58

| blocks | cause label | first | last |
|---|---|---|---|
| 18 | diff 0901 0916 091f 0920 | ops - | 69331 | 112390 |
| 17 | diff 060a | ops 0x609 | 61482 | 113313 |
| 15 | unsupported: unsupported: pTDH grant scan / settle (rule #): a grant scan is under way; only the empty-book steps are modelled (no grant exists: no # / # | 92253 | 112353 |
| 12 | diff 0901 0a06 | ops 0x102 | 62264 | 106428 |
| 11 | diff 0102 0901 0a06 | ops 0x10f | 61265 | 106598 |
| 10 | diff 0003 0004 0005 0101 0102 0103 010a 0117 011d 011e 0901 0a06 1101 1102 1104 | ops 0x10f | 74909 | 103041 |
| 10 | diff 0901 0a06 | ops 0x401 | 101647 | 112907 |
| 8 | diff 0003 0004 0005 0403 0501 0502 0901 0a06 | ops 0x501 | 91034 | 105306 |
| 8 | unsupported: unsupported: pTDH grant scan / settle (rule #): a grant scan would start with grants on the book; only the empty-book steps are modelled (no | 92252 | 112351 |
| 6 | unsupported: unsupported: expiry queue: item kind #x# is due and its effect is not modelled here (items::run_item_at) | 95090 | 106573 |
| 5 | diff 0c17 | ops - | 66152 | 112074 |
| 5 | diff 0501 0901 0a06 | ops 0x502 | 81503 | 107397 |
| 5 | diff 0501 0502 0901 0a06 | ops 0x502 | 101651 | 107493 |
| 4 | diff 0901 0a06 | ops 0x110 | 65683 | 103354 |
| 4 | diff 0901 0a06 | ops 0x103 | 75471 | 90351 |
| 4 | diff 0901 0a06 | ops 0x101 | 81866 | 106364 |
| 4 | unsupported: op 0x801 no handler | 90999 | 111519 |
| 4 | diff 0901 0902 0910 0912 0913 0914 0915 0916 0917 091d 091e 091f 0920 | ops - | 98011 | 112364 |
| 3 | diff 0c13 0c14 | ops - | 63557 | 80800 |
| 3 | diff 0901 0916 0920 | ops - | 63569 | 92254 |
| 3 | diff 0607 0609 060e 0901 0a06 | ops 0x606 | 71499 | 111934 |
| 3 | invalid: invalid block: Op::check rejected the DELEGATION_REVOKE (code #x#, detail #x#) | 94401 | 94513 |
| 3 | diff 0901 0a06 | ops 0x502 | 108237 | 112910 |
| 2 | diff 0003 0004 0005 0901 0902 0910 0912 0913 0914 0915 0916 0917 091d 091e 091f 0920 | ops - | 63561 | 89405 |
| 2 | unsupported: op 0x1405 no handler | 65021 | 66696 |
| 2 | unsupported: op 0x1407 no handler | 66689 | 71626 |
| 2 | unsupported: op 0x1411 no handler | 66704 | 71712 |
| 2 | unsupported: op 0x1410 no handler | 66734 | 71734 |
| 2 | diff 0c13 | ops - | 67991 | 78242 |
| 2 | unsupported: unsupported: gap in SETTLEMENT_REQUEST: #x# settle_step with entries: the scoring loop (exec::result score / keep_winner, the # order) is de | 71549 | 113055 |
| 2 | diff 0701 0702 0703 0704 0706 0901 0a06 | ops 0x701 | 73263 | 73272 |
| 2 | diff 0603 0607 0609 060e 060f 0612 0901 0a06 | ops 0x606 | 80448 | 80449 |
| 2 | diff 0901 0a06 | ops 0x901 | 85395 | 85399 |
| 2 | diff 0901 0a06 | ops 0x701 | 96690 | 111070 |
| 2 | diff 060b 0901 0a06 | ops 0x607 | 103175 | 103188 |
| 2 | unsupported: unsupported: gap in POLL_BALLOT_SET: #x#: the node's held TDH day lists for the poll's snapshot day are not available (hooks.tdh_held); the  | 104726 | 105027 |
| 2 | unsupported: unsupported: session key uses a nonce lane for the first time (# absent): whether the envelope's nonce::set_next bumps #.lanesUsed (and any  | 105980 | 106079 |
| 2 | diff 0b15 0b16 | ops - | 109441 | 112314 |
| 2 | unsupported: unsupported: IDENTITY_MERGE with a signature list other than (role # wallet key, role # consent) of two #-byte signatures | 110617 | 111302 |
| 2 | unsupported: unsupported: gap in IDENTITY_MERGE_STEP: rule-# stepped identity merge: the handler's state writes, base work and numeric result codes are n | 110668 | 111328 |
| 1 | diff 0612 | ops - | 60716 | 60716 |
| 1 | unsupported: op 0x1001 no handler | 63536 | 63536 |
| 1 | unsupported: unsupported: gap in POLICY_SET: POLICY_SET on a principal with no # record (error exit not decoded) | 64977 | 64977 |
| 1 | diff 0101 0105 013c | ops - | 66391 | 66391 |
| 1 | unsupported: op 0x1408 no handler | 66739 | 66739 |
| 1 | diff 0910 | ops - | 69301 | 69301 |
| 1 | diff 0603 0607 0609 060e 0901 0a06 | ops 0x606 | 71525 | 71525 |
| 1 | unsupported: unsupported: BALANCE_TRANSFER of a principal-bound tx (kind-# holder, policy term, auth) | 73601 | 73601 |
| 1 | diff 0003 0004 0005 0901 0902 0912 0913 0914 0915 0916 0920 | ops - | 80786 | 80786 |
| 1 | diff 0607 0609 060e 0901 0916 091f 0920 0a06 | ops 0x606 | 80807 | 80807 |
| 1 | unsupported: unsupported: gap in RATING_SET: RATING_SET while a # reduction job exists: the scan::reducing / merging predicate of rating::set is not deco | 83674 | 83674 |
| 1 | diff 0901 0916 0920 0c13 0c14 | ops - | 86518 | 86518 |
| 1 | diff 0901 0914 0916 0920 | ops - | 89400 | 89400 |
| 1 | diff 0901 0916 091f 0920 | ops 0x102 | 89408 | 89408 |
| 1 | unsupported: op 0x140c no handler | 95033 | 95033 |
| 1 | diff 0901 0902 0912 0913 0914 0915 0916 0920 | ops - | 95141 | 95141 |
| 1 | unsupported: unsupported: POLICY_SET v# with a signature list other than one #-byte signature: entries (role, keyType, sig len) [(#, #, #), (#, #, #), (# | 102874 | 102874 |
| 1 | diff 0912 | ops - | 112315 | 112315 |

### Distinct cause signatures (exact family:category sets): 92

| blocks | status | op types | differing rows (family:key-length:category) | first | last |
|---|---|---|---|---|---|
| 18 | diff  | - | 0901:only-official 0916:only-official 091f:only-official 0920:only-official | 69331 | 112390 |
| 17 | diff  | 0x609 | 060a:value-differs | 61482 | 113313 |
| 12 | diff  | 0x102 | 0901:value-differs 0a06:value-differs | 62264 | 106428 |
| 11 | diff  | 0x10f | 0102:value-differs 0901:value-differs 0a06:value-differs | 61265 | 106598 |
| 10 | diff  | 0x10f | 0003:only-ours 0004:only-ours 0005:only-ours 0101:only-ours 0102:only-ours 0103:only-ours 010a:only-ours 0117:only-ours 011d:only-official 011e:only-official 0901:value-differs 0a06:value-differs 1101 | 74909 | 103041 |
| 10 | diff  | 0x401 | 0901:value-differs 0a06:value-differs | 101647 | 112907 |
| 8 | diff  | 0x501 | 0003:only-official 0004:only-official 0005:only-official 0403:only-official 0501:only-official 0502:only-official 0901:value-differs 0a06:value-differs | 91034 | 105306 |
| 5 | diff  | - | 0c17:value-differs | 66152 | 112074 |
| 5 | diff  | 0x502 | 0501:only-official 0901:value-differs 0a06:value-differs | 81503 | 107397 |
| 5 | diff  | 0x502 | 0501:only-official 0502:only-official 0901:value-differs 0a06:value-differs | 101651 | 107493 |
| 4 | diff  | 0x110 | 0901:value-differs 0a06:value-differs | 65683 | 103354 |
| 4 | diff  | 0x103 | 0901:value-differs 0a06:value-differs | 75471 | 90351 |
| 4 | diff  | 0x101 | 0901:value-differs 0a06:value-differs | 81866 | 106364 |
| 4 | unsupported unsupported: pTDH grant scan / settle (rule #): a grant scan | - | 0612:only-official 0708:only-official 081b:only-official 0901:only-official 0902:only-official 0910:only-official 0911:only-official 0912:only-official 0913:only-official 0916:only-official 0920:only- | 95130 | 103745 |
| 4 | unsupported unsupported: pTDH grant scan / settle (rule #): a grant scan | - | 0708:only-official 0816:only-official 081b:only-official 0901:only-official 0902:only-official 0910:only-official 0911:only-official 0912:only-official 0913:only-official 0916:only-official 0920:only- | 100869 | 112352 |
| 3 | diff  | 0x606 | 0607:only-official 0607:value-differs 0609:value-differs 060e:only-official 060e:only-ours 0901:value-differs 0a06:value-differs | 71499 | 111934 |
| 3 | diff  | - | 0901:only-official 0901:only-ours 0901:put-vs-delete 0902:value-differs 0910:value-differs 0912:only-official 0912:only-ours 0913:only-official 0913:only-ours 0914:only-official 0915:only-official 091 | 100874 | 112364 |
| 3 | diff  | 0x502 | 0901:value-differs 0a06:value-differs | 108237 | 112910 |
| 2 | diff  | - | 0c13:value-differs 0c14:value-differs | 63557 | 64695 |
| 2 | diff  | - | 0901:value-differs 0916:value-differs 0920:value-differs | 63569 | 92254 |
| 2 | diff  | - | 0c13:value-differs | 67991 | 78242 |
| 2 | diff  | 0x701 | 0701:only-ours 0702:only-ours 0703:only-ours 0704:only-ours 0706:only-ours 0901:value-differs 0a06:value-differs | 73263 | 73272 |
| 2 | diff  | 0x606 | 0603:only-ours 0607:only-ours 0609:only-ours 060e:only-ours 060f:only-ours 0612:only-ours 0901:value-differs 0a06:value-differs | 80448 | 80449 |
| 2 | diff  | 0x901 | 0901:only-ours 0901:value-differs 0a06:value-differs | 85395 | 85399 |
| 2 | unsupported unsupported: pTDH grant scan / settle (rule #): a grant scan | - | 010d:only-official 0708:only-official 0816:only-official 081b:only-official 0901:only-official 0902:only-official 0904:only-official 0910:only-official 0911:only-official 0912:only-official 0913:only- | 92252 | 112351 |
| 2 | invalid invalid block: Op::check rejected the DELEGATION_REVOKE (cod | 0x121 | 0120:only-official 0121:only-official 0122:only-official 0202:only-official 0901:only-official 0911:only-official 0912:only-official 0a06:only-official 0a07:only-official 0c10:only-official 0c11:only- | 94417 | 94513 |
| 2 | unsupported unsupported: pTDH grant scan / settle (rule #): a grant scan | - | 010d:only-official 0708:only-official 0816:only-official 081b:only-official 0901:only-official 0902:only-official 0910:only-official 0911:only-official 0912:only-official 0913:only-official 0916:only- | 95128 | 106609 |
| 2 | diff  | 0x701 | 0901:value-differs 0a06:value-differs | 96690 | 111070 |
| 2 | diff  | 0x607 | 060b:value-differs 0901:value-differs 0a06:value-differs | 103175 | 103188 |
| 2 | diff  | - | 0b15:only-official 0b16:only-official | 109441 | 112314 |
| 2 | unsupported unsupported: gap in IDENTITY_MERGE_STEP: rule-# stepped iden | 0x114 | 0101:only-official 0104:only-official 0105:only-official 0113:only-official 0202:only-official 0901:only-official 0911:only-official 0912:only-official 0a06:only-official 0a07:only-official 0c10:only- | 110668 | 111328 |
| 1 | diff  | - | 0612:value-differs | 60716 | 60716 |
| 1 | unsupported unsupported: op #x# (no such op) [official rule # base work  | 0x1001 | 0003:only-official 0004:only-official 0005:only-official 0202:only-official 0901:only-official 0911:only-official 0912:only-official 0a06:only-official 0a07:only-official 0c10:only-official 0c11:only- | 63536 | 63536 |
| 1 | diff  | - | 0003:only-official 0004:only-official 0005:only-official 0901:only-official 0901:only-ours 0901:put-vs-delete 0901:value-differs 0902:value-differs 0910:value-differs 0912:only-official 0913:only-offi | 63561 | 63561 |
| 1 | unsupported unsupported: gap in POLICY_SET: POLICY_SET on a principal wi | 0x105 | 0109:only-official 0202:only-official 0901:only-official 0911:only-official 0912:only-official 0a06:only-official 0a07:only-official 0c10:only-official 0c11:only-official 0c12:only-official 0c15:only- | 64977 | 64977 |
| 1 | unsupported unsupported: op #x# (no such op) [official rule # base work  | 0x1405 | 0003:only-official 0004:only-official 0005:only-official 0202:only-official 0901:only-official 0911:only-official 0912:only-official 0a06:only-official 0a07:only-official 0c10:only-official 0c11:only- | 65021 | 65021 |
| 1 | diff  | - | 0101:only-official 0105:only-official 013c:only-official | 66391 | 66391 |
| 1 | unsupported unsupported: op #x# (no such op) [official rule # base work  | 0x1407 | 0202:only-official 0901:only-official 0911:only-official 0912:only-official 0a06:only-official 0a07:only-official 0c10:only-official 0c11:only-official 1703:only-official 1712:only-official 1715:only- | 66689 | 66689 |
| 1 | unsupported unsupported: op #x# (no such op) [official rule # base work  | 0x1405 | 0003:only-official 0004:only-official 0005:only-official 0202:only-official 0901:only-official 0911:only-official 0912:only-official 0a06:only-official 0a07:only-official 0c10:only-official 0c11:only- | 66696 | 66696 |
| 1 | unsupported unsupported: op #x# (no such op) [official rule # base work  | 0x1411 | 0202:only-official 0901:only-official 0911:only-official 0912:only-official 0a06:only-official 0a07:only-official 0c10:only-official 0c11:only-official 0c12:only-official 0c15:only-official 0c19:only- | 66704 | 66704 |

## Update (branch claude/fix-ptdh): control-change path, 0x0f45, 0x114 wiring

Teacher-forced from the official pre-state (`mn` of this branch, 60,141..=111,400, cascade from 83,674 unchanged, it is the same on the base build): ok 43,644, diff 7,588, unsupported 28.
Now matching: the 10 "control change signed by no senior wallet" blocks (74,909, 81,699, 81,825, 82,296, 93,312, 94,475, 94,479, 97,278, 102,871, 103,041) and the CONTROL_DUE items 0x0f45 (95,090, 103,705-7). Official control rule re-expressed in `src/exec/control.rs` (from chain-exec `control.rs`, Apache-2.0).
Still differing or unsupported: poll close 0x0f37 (106,572-3: 0x0b15/0x0b16 rows and 0x0613 delete, poll_close is wired but not exact), merge 0x113/0x114 (110,617 and 111,302 gap: source with a handle or earlier merges; 110,668 and 111,328 RU 261,100 vs 250,000 and 275,300 vs 259,750 plus 0901 rows), 0x609 settle with entries (71,549, 113,055), PTDH 0x801-0x804, the pTDH grant scan with a book (23 blocks), the P65 walk. No day is marked verified.

## Update (branch claude/fix-ptdh3): PTDH_GRANT 0x801

New `src/exec/ptdh_ops.rs` re-expresses official `handlers/ptdh.rs` (Apache-2.0, v0.31.18) plus `ptdh_ops::check_grant`/`check_scope` and the read-once charging of `ptdh/once.rs` (3,700 present / 2,400 absent per record, cap_wallet per wallet, `prepay` into growth). Wired in `exec::later` (OPS, base_work, check, dispatch, wants), `ops.rs` and `tx_exec.rs`.
Teacher-forced from the official pre-state (75,370..=96,000 on this build): 0x801 at 90,999, 93,097 and 95,907 now ok with RU equal to the header (291,440, 438,880, 405,180). 111,519 uses the same handler and was not re-run (disk); the three 0x606 txs in that block are unchanged.
Not done: grant scan with a book and the P65 walk (23 blocks), 0x802-0x804 (no real blocks), 0x113/0x114 stepped merge (110,617, 111,302 gap; 110,668 and 111,328 RU is 11,100 over, plus an extra `0901` kind 2/3 and a left `0104` row), 0x140c (95,033), nft.rs gaps, 0x1009 signed form. No day is marked verified.


## Update 2 (branch claude/fix-ptdh2): 0x609 settle with entries, standing seed, poll close, and the off-roster cascade measured

Teacher-forced from the official pre-state, 60,141..=113,346, this branch (on top of PR 249): ok 43,684, diff 9,491, unsupported 31. **9,427 of the 9,491 diffs are one signature, a cascade that starts at block 83,674** (see below); the other 64 diff blocks are the older per-op groups (0x102 / 0x10f / 0x401 / 0x501 / 0x502 / 0x606 / 0x701 write-set or RU rows). No day is marked verified.

* 0x609 SETTLEMENT_REQUEST with entries (`exec::decisions::settle_with_entries`, from `decisions/count.rs`, `score.rs`, `entry.rs`; Apache-2.0, re-expressed): real block 71,549 now equals the official write set and RU (6,097,550). 113,055 matches apart from the cascade rows. Unit test with three entries and a partial pass in `src/exec/decisions.rs`. No opcase / synthdump synthetic case was added (the harness was not rebuilt: disk).
* Poll close (0x0f37): the wave's `PollCount` is deleted at 0 (every typed record is). 106,572-3 no longer differ.
* Rule-19 standing seed (`state_predict::standing_seed`, over `rule19::standing`): rows `0b15` / `0b16` (4-byte header) from the parent's `0c10` mix. 106,572 now equal. Its 2,000 RU a day is not taken out of the settle's room (not needed by any block compared).
* RATING_SET of a wave while a `0709` job exists: now `scan::reducing(p, 3)` as in `handlers/wave_rep.rs` (no gap).
* `EXEC_TEACHER_DUMP=<height>` prints the full differing rows of one block.

**The cascade from 83,674 (first real divergence).** The first diff is 83,674 (the block that starts the 113-rating reduction job `0709`, 48 reduce steps). Ours writes one best-effort settle / off-roster unit (`0901` x2, `0916`, `0920`, `091f`: count 16, next 0 -> 1, left 1 -> 0) that the official block does not, and it repeats it in every later block for 9,427 blocks because the official state never takes it. `off_call_candidate` says "not pending" there; the unit comes from the regular-walk branch of `predict_settle::settle_room` (`0910` idle, an `0911` day 20799 older than the applied day 20801). The room left after the reduction steps (about 94,500 RU of 2,000,000) is not what stops the official walk, so the official condition for taking that day / account is not what `settle_room` models. Not fixed.

Still differing or unsupported (31 unsupported): pTDH grant scan with a book (23 blocks), PTDH 0x801 (4), 0x113 signature list (110,617, 111,302) and 0x114 RU/rows (110,668, 111,328), 0x1408, 0x140c (K1's area), and the 0x0b15 `0d07` rows at 109,441 / 112,314.
