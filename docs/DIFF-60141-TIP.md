# Teacher-forced differential, blocks 60,141 to the tip (113,346): every block and rule where `meme-node execute` differs from the official executor

Generated 2026-12-24 by `scripts/teacher_forced.sh` + `scripts/tf_summary.py` on the official source v0.31.18 (`tools/official-harness`) from the valid snapshot of block 60,140.
**This is difference-finding only. No day is verified by it.** The official executor is the answer key; nothing here says our executor is right where the two agree beyond the rows compared.

## Result in one paragraph

53,206 blocks (60,141..=113,346, rules 11 to 19, 19 daily applies) were compared. The official harness reproduces **every one of the 53,206 header `state_root`s** (so the harness, the
derived TDH lists of the 19 days 20793..20811 and the rule-13 handle-fixes input are all consistent with the chain). Our executor, started on the official pre-state of each block, gives the same write set and RU as the official one in
**45,071 blocks (84.7%)** and differs in **8,135 (15.3%)**: 7,536 with a different write set, 596 where it stops with `unsupported`, 3 `invalid block`. The differences group into **119 coarse cause labels / 398 exact row signatures**, which I judge to be
about **50 distinct causes**: 28 distinct `unsupported` reasons (12 of them an op type with no handler) and about 22 write-set causes. One cause dominates by count: the **rule-13 EthInput / head block-end step** (families `0e01 0e05 0e0d 0e0e 0e0f 0e10`, and `0e11` from rule 18) is not run by
our executor and accounts for **7,071 of the 7,536 write-set differences** (6,896 blocks differ in nothing else); behind it the rest is small and mostly one-off. Caveat for a day estimate: a block that stops with `unsupported` shows only its first reason, and the 596 such blocks, plus the EthInput
blocks (whose other rows are compared but whose EthInput rows are only-official), can hide further differences until the first cause is fixed. Counts per op type / rule / block kind follow, and the machine-readable versions are `data/tf-counts-60141-tip.json` (all counts, the 119 labels, all unsupported reasons with first / last height) and `data/tf-blocks-60141-tip.tsv.gz` (one line per block: height, rule, status, kind, op types, differing families, message).

## How it works

1. **Official side** (`tools/official-harness`, `--continue --dump-all`): the official `build_block` runs each block 60,141.. from the official state after the previous block. Per block it writes the whole official write set (`TFOPS2` gzip stream: height, official root, header root, writes, the roster lists the block's 22:00 fix produced). A block whose official root differs from the header does not stop the run (none did).
2. **Ours** (`EXEC_TEACHER=<dump> EXEC_TEACHER_OUT=<jsonl> meme-node execute ...`, `src/teacher.rs`): for block N our executor predicts block N on the state **it holds, which is the official state after N-1**, compares our write set with the official one (rows that do not change the pre-state are dropped on both sides, so a write that changes nothing is not a difference), writes one JSON line, and then **applies the official writes**, not ours. Our roster lists (a side structure of the executor) are replaced by the official fix's list the same way. A difference, an `unsupported` or an error in block N therefore never hides block N+1.
   `EXEC_TEACHER_SKIP_UNCODED=1` makes the `block_end::UNCODED` guard (rule 13 EthInput, rule 18 EthDeliver, ...) list the step as skipped instead of stopping the block, so the rest of the block is still compared; the skipped steps then show as `only-official` rows (`skipped_steps` in the JSON line).
3. `scripts/tf_summary.py` turns the lines into the counts JSON, the per-block TSV and the tables below.

Inputs that had to be built (all public chain data or already-private files, nothing committed): the start state is `valid-60140.snap.gz` (our replay matches the real header root of every block 37,414..60,140); the **TDH wallet lists of days 20793..20811** were derived day by day (`tools/eth_days_fetch.py` for the Ethereum data, `scripts/derive_tdh_membership.py` with the identity membership
of the official state at the day's first slot, written by the harness `--members-days`); every one of the 19 reproduces the on-chain `TdhDailyApply` item exactly (`PASS (ITEM)`), and they are the lists the official run uses; the **handle-fixes file of rule 13**
(`handleFixes-9c1ab6f0...`, 52 bytes, one entry) was cut out of the archived 0.31.6 release binary by its keccak256 (the schedule names it; never run, bytes only; it stays in the private genesis folder, not in the repository). Without it the official executor stops at 66,391.

Not covered: BLS and network are stubbed (`AcceptAll`): a block whose BLS material would not verify is not detected; secp256k1 / Ed25519 / P-256 are the official ones. Our block-end step that forms the commitment words (history list, EthInput root) is not part of the comparison (our history list is stale from 60,169, where our codec cannot form the transaction ids of op `0x1009`).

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

blocks 60141..113346: 53206 compared; diff 7536, invalid 3, ok 45071, unsupported 596
official root = header root: 53206/53206; our own commitment words over the official writes = header root: 28/53206 (informational only: our history list goes stale at the first block whose transaction ids our codec cannot form, 60,169, so this count says nothing about the write sets); differing blocks (not ok): 8135

| status | blocks |
|---|---|
| diff | 7536 |
| invalid | 3 |
| ok | 45071 |
| unsupported | 596 |

| block kind | diff | invalid | ok | unsupported |
|---|---|---|---|---|
| tx block | 279 | 3 | 797 | 71 |
| tx-less block | 7255 | 0 | 44257 | 525 |
| day-roll (TdhDailyApply block) | 2 | 0 | 17 | 0 |

| rule | diff | invalid | ok | unsupported |
|---|---|---|---|---|
| 11 | 15 | 0 | 3353 | 11 |
| 12 | 22 | 0 | 2842 | 7 |
| 13 | 465 | 0 | 2365 | 35 |
| 14 | 448 | 0 | 2388 | 35 |
| 15 | 441 | 0 | 2404 | 29 |
| 16 | 2275 | 0 | 11918 | 157 |
| 17 | 948 | 3 | 4713 | 75 |
| 18 | 1867 | 0 | 9472 | 143 |
| 19 | 1055 | 0 | 5616 | 104 |

| op type (blocks holding it) | diff | invalid | ok | unsupported |
|---|---|---|---|---|
| (no tx) | 7257 | 0 | 44274 | 525 |
| 0x606 | 36 | 0 | 248 | 3 |
| 0x701 | 42 | 0 | 193 | 4 |
| 0x901 | 68 | 0 | 137 | 3 |
| 0x102 | 24 | 0 | 66 | 1 |
| 0x101 | 10 | 0 | 43 | 4 |
| 0x604 | 6 | 0 | 35 | 0 |
| 0x301 | 1 | 0 | 31 | 0 |
| 0x605 | 2 | 0 | 24 | 0 |
| 0x10f | 21 | 0 | 0 | 0 |
| 0x903 | 15 | 0 | 1 | 4 |
| 0x609 | 0 | 0 | 0 | 19 |
| 0x103 | 13 | 0 | 2 | 0 |
| 0x131 | 3 | 0 | 11 | 0 |
| 0x502 | 13 | 0 | 0 | 0 |
| 0x120 | 2 | 0 | 8 | 0 |
| 0x401 | 10 | 0 | 0 | 0 |
| 0x501 | 8 | 0 | 0 | 0 |
| 0x105 | 0 | 0 | 0 | 6 |
| 0x110 | 4 | 0 | 0 | 0 |
| 0x801 | 0 | 0 | 0 | 4 |
| 0x121 | 0 | 3 | 0 | 0 |
| 0x1004 | 0 | 0 | 0 | 2 |
| 0x1009 | 0 | 0 | 0 | 2 |
| 0x1005 | 0 | 0 | 0 | 2 |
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
| 0xa01 | 0 | 0 | 0 | 1 |
| 0x611 | 0 | 0 | 0 | 1 |
| 0x130 | 0 | 0 | 1 | 0 |
| 0x610 | 0 | 0 | 0 | 1 |
| 0x603 | 0 | 0 | 0 | 1 |
| 0x1401 | 0 | 0 | 0 | 1 |
| 0x140c | 0 | 0 | 0 | 1 |

| differing row family | blocks |
|---|---|
| 0e0e | 7234 |
| 0e0d | 7200 |
| 0e0f | 3732 |
| 0e10 | 3732 |
| 0e05 | 3693 |
| 0e01 | 3692 |
| 0e11 | 1426 |
| 0912 | 852 |
| 0923 | 825 |
| 0924 | 825 |
| 0a06 | 761 |
| 0901 | 666 |
| 0911 | 599 |
| 0a07 | 599 |
| 0c10 | 599 |
| 0c11 | 599 |
| 0c12 | 584 |
| 0c15 | 584 |
| 0c19 | 559 |
| 0c1a | 559 |
| 0928 | 521 |
| 0c16 | 461 |
| 0922 | 399 |
| 0612 | 374 |
| 0916 | 367 |
| 0708 | 367 |
| 0920 | 326 |
| 0910 | 305 |
| 0913 | 299 |
| 0902 | 266 |
| 0c18 | 157 |
| 0003 | 101 |
| 0004 | 101 |
| 0005 | 101 |
| 0d07 | 95 |
| 0d0a | 94 |
| 0d0b | 94 |
| 0202 | 74 |
| 1101 | 69 |
| 1102 | 69 |
| 0701 | 69 |
| 0703 | 69 |
| 0704 | 68 |
| 1104 | 66 |
| 0905 | 53 |
| 0906 | 53 |
| 0709 | 52 |
| 091f | 49 |
| 1214 | 44 |
| 081b | 43 |
| 0609 | 39 |
| 0102 | 31 |
| 0101 | 23 |
| 060f | 23 |
| 0601 | 22 |
| 0816 | 22 |
| 060a | 21 |
| 0103 | 20 |
| 010a | 20 |
| 0117 | 20 |
| 0c13 | 20 |
| 0501 | 20 |
| 0607 | 19 |
| 0c17 | 18 |
| 0904 | 18 |
| 0603 | 18 |
| 060e | 16 |
| 0c14 | 15 |
| 0611 | 15 |
| 0c21 | 15 |
| 0c24 | 15 |
| 0702 | 15 |
| 0706 | 15 |
| 0914 | 14 |
| 011d | 14 |
| 011e | 14 |
| 0502 | 13 |
| 0915 | 11 |
| 0917 | 11 |
| 091d | 8 |
| 091e | 8 |
| 0604 | 8 |
| 0811 | 8 |
| 0818 | 8 |
| 0819 | 8 |
| 0403 | 8 |
| 010d | 8 |
| 0707 | 8 |
| 1202 | 6 |
| 0109 | 6 |
| 1703 | 6 |
| 060b | 6 |
| 0810 | 5 |
| 0812 | 5 |
| 0813 | 5 |
| 0d0c | 5 |
| 081a | 4 |
| 0113 | 4 |
| 1702 | 3 |
| 0105 | 3 |
| 1710 | 3 |
| 0120 | 3 |
| 0121 | 3 |
| 0122 | 3 |
| 0118 | 3 |
| 0d05 | 3 |
| 0d06 | 3 |
| 0b15 | 3 |
| 0b16 | 3 |
| 1203 | 2 |
| 1211 | 2 |
| 1712 | 2 |
| 1715 | 2 |
| 1711 | 2 |
| 0605 | 2 |
| 0610 | 2 |
| 060c | 2 |
| 0201 | 2 |
| 0301 | 2 |
| 0613 | 2 |
| 0104 | 2 |
| 1201 | 1 |
| 013c | 1 |
| 1704 | 1 |
| 1716 | 1 |
| 1717 | 1 |
| 0a01 | 1 |
| 060d | 1 |
| 1701 | 1 |
| 1705 | 1 |
| 1706 | 1 |
| 0705 | 1 |

### Blocks where our executor says unsupported / invalid / error

* `unsupported: MarkClean part-way through a day with no AttestDay (official invariant)`: 503 blocks (66443-66469, 69310-69340, 72182-72208, 75374-75402, 77922-77950, 80797-80823, 83666-83695, 86534-86569, 89407-89441, 92271-92300, 95147-95176, 98017-98044, ... (17 ranges))
* `unsupported: op #x# (no such op) [official rule # base work # RU, no handler here]`: 22 blocks (60141, 60169, 63323, 63337, 63359, 63379, 63536, 65021, 66689, 66696, 66704, 66734, ... (22 ranges))
* `unsupported: SETTLEMENT_REQUEST of a bare key (no principal)`: 19 blocks (61482, 61615, 62683, 67592, 71549, 73291, 77187, 78794, 85239, 85758, 90224, 91428, ... (19 ranges))
* `unsupported: pTDH grant scan / settle (rule #): a grant scan is under way; only the empty-book steps are modelled (no grant exists: no # / #`: 15 blocks (92253, 95129-95130, 97999-98000, 100869-100870, 103744-103745, 106610-106611, 109479-109480, 112352-112353)
* `unsupported: pTDH grant scan / settle (rule #): a grant scan would start with grants on the book; only the empty-book steps are modelled (no`: 8 blocks (92252, 95128, 97998, 100868, 103743, 106609, 109478, 112351)
* `unsupported: queue::run: item # of bucket # (day #) is due and executing a queue item is not modelled (items::run_item_at)`: 6 blocks (95090, 103705-103707, 106572-106573)
* `unsupported: PENDING_CLAIM signed by a key of type # (docs/TX-ENVELOPE.md)`: 4 blocks (61605, 63618, 65883, 67069)
* `unsupported: POLICY_SET signed by a key of type # (docs/TX-ENVELOPE.md)`: 4 blocks (61607, 63621, 65885, 67072)
* `invalid block: Op::check rejected the DELEGATION_REVOKE (code #x#, detail #x#)`: 3 blocks (94401, 94417, 94513)
* `unsupported: gap in POLL_BALLOT_SET: #x#: the node's held TDH day lists for the poll's snapshot day are not available (hooks.tdh_held); the `: 2 blocks (104726, 105027)
* `unsupported: session key uses a nonce lane for the first time (# absent): whether the envelope's nonce::set_next bumps #.lanesUsed (and any `: 2 blocks (105980, 106079)
* `unsupported: IDENTITY_MERGE with a signature list other than (role # wallet key, role # consent) of two #-byte signatures`: 2 blocks (110617, 111302)
* `unsupported: gap in IDENTITY_MERGE_STEP: rule-# stepped identity merge: the handler's state writes, base work and numeric result codes are n`: 2 blocks (110668, 111328)
* `unsupported: gap in POLICY_SET: POLICY_SET on a principal with no # record (error exit not decoded)`: 1 blocks (64977)
* `unsupported: BALANCE_TRANSFER of a principal-bound tx (kind-# holder, policy term, auth)`: 1 blocks (73601)
* `unsupported: op #x# FEE_SPONSOR_SET [official rule # base work # RU, no handler here]`: 1 blocks (76466)
* `unsupported: op #x# DECISION_ARCHIVE [official rule # base work # RU, no handler here]`: 1 blocks (77724)
* `unsupported: op #x# DECISION_CREATE [official rule # base work # RU, no handler here]`: 1 blocks (91231)
* `unsupported: op #x# DECISION_OPEN [official rule # base work # RU, no handler here]`: 1 blocks (91239)
* `unsupported: tx with a signature list other than one #-byte signature`: 1 blocks (102874)

### Cause labels (coarse): 119

| blocks | cause label | first | last |
|---|---|---|---|
| 6896 | diff EthInput 0e** | ops - | 66392 | 113342 |
| 503 | unsupported: unsupported: MarkClean part-way through a day with no AttestDay (official invariant) | 66443 | 112399 |
| 186 | diff 0901 0902 0910 0912 0913 0916 0920 0922 0923 0924 | ops - | 66430 | 112366 |
| 46 | diff 0003 0004 0005 0901 0905 0906 0a06 1101 1102 1104 | ops 0x901 | 61249 | 109200 |
| 37 | diff EthInput 0e** | ops 0x701 | 68320 | 112525 |
| 32 | diff 1214 | ops - | 106582 | 106668 |
| 28 | diff EthInput 0e** 0901 0902 0910 0912 0913 0916 0920 0922 0923 0924 | ops - | 66427 | 112361 |
| 28 | diff EthInput 0e** | ops 0x606 | 66629 | 110943 |
| 19 | unsupported: unsupported: SETTLEMENT_REQUEST of a bare key (no principal) | 61482 | 113313 |
| 18 | diff 0c17 | ops - | 60403 | 112074 |
| 17 | diff EthInput 0e** | ops 0x901 | 66641 | 110230 |
| 15 | unsupported: unsupported: pTDH grant scan / settle (rule #): a grant scan is under way; only the empty-book steps are modelled (no grant exists: no # / # | 92253 | 112353 |
| 14 | diff 0901 0a06 | ops 0x903 | 63352 | 109202 |
| 12 | diff 0901 0a06 | ops 0x103 | 61509 | 97557 |
| 11 | diff 0901 0a06 | ops 0x102 | 62264 | 106428 |
| 11 | diff 0708 0922 0923 0924 0928 | ops - | 69309 | 112370 |
| 11 | diff EthInput 0e** | ops 0x102 | 73899 | 107091 |
| 10 | diff 0910 0922 0923 0924 | ops - | 66434 | 112367 |
| 10 | diff EthInput 0e** 1214 | ops - | 106580 | 106670 |
| 9 | diff 0102 0901 0a06 | ops 0x10f | 61265 | 101617 |
| 9 | diff 0901 0a06 | ops 0x401 | 101647 | 112859 |
| 8 | diff 0901 0910 0916 0920 0922 0923 0924 | ops - | 69307 | 112369 |
| 8 | diff 0003 0004 0005 0101 0102 0103 010a 0117 011d 011e 0901 0a06 1101 1102 1104 | ops 0x10f | 74909 | 103041 |
| 8 | unsupported: unsupported: pTDH grant scan / settle (rule #): a grant scan would start with grants on the book; only the empty-book steps are modelled (no | 92252 | 112351 |
| 7 | diff 0901 0910 0912 0916 0920 0922 0923 0924 | ops - | 80792 | 109489 |
| 6 | diff EthInput 0e** | ops 0x101 | 68548 | 106363 |
| 6 | diff 0003 0004 0005 0403 0501 0502 0901 0a06 | ops 0x501 | 91034 | 105161 |
| 6 | unsupported: unsupported: queue::run: item # of bucket # (day #) is due and executing a queue item is not modelled (items::run_item_at) | 95090 | 106573 |
| 5 | diff EthInput 0e** | ops 0x604 | 85584 | 107819 |
| 5 | diff 0910 0912 0922 0923 0924 | ops - | 100880 | 109494 |
| 5 | diff 0501 0502 0901 0a06 | ops 0x502 | 101651 | 107493 |
| 4 | unsupported: unsupported: PENDING_CLAIM signed by a key of type # (docs/TX-ENVELOPE.md) | 61605 | 67069 |
| 4 | unsupported: unsupported: POLICY_SET signed by a key of type # (docs/TX-ENVELOPE.md) | 61607 | 67072 |
| 4 | diff 0901 0a06 | ops 0x110 | 65683 | 103354 |
| 4 | diff 0003 0004 0005 0901 0902 0910 0912 0913 0916 0920 0922 0923 0924 | ops - | 72180 | 103761 |
| 4 | diff 0501 0901 0a06 | ops 0x502 | 81503 | 95845 |
| 4 | diff 0901 0a06 | ops 0x101 | 81866 | 106364 |
| 4 | diff 0901 0902 0910 0912 0916 0920 0922 0923 0924 | ops - | 83655 | 112360 |
| 4 | unsupported: op 0x801 no handler | 90999 | 111519 |
| 4 | diff 0901 0902 0910 0912 0913 0914 0915 0916 0917 091d 091e 091f 0920 0922 0923 0924 | ops - | 98011 | 112364 |
| 3 | diff 0708 0901 0916 091f 0920 0922 0923 0924 0928 | ops - | 66442 | 77921 |
| 3 | diff EthInput 0e** | ops 0x131 | 78871 | 92580 |
| 3 | invalid: invalid block: Op::check rejected the DELEGATION_REVOKE (code #x#, detail #x#) | 94401 | 94513 |
| 2 | unsupported: op 0x1004 no handler | 60141 | 63359 |
| 2 | unsupported: op 0x1009 no handler | 60169 | 63379 |
| 2 | unsupported: op 0x1005 no handler | 63323 | 63337 |
| 2 | diff 0c13 0c14 | ops - | 63557 | 64695 |
| 2 | unsupported: op 0x1405 no handler | 65021 | 66696 |
| 2 | unsupported: op 0x1407 no handler | 66689 | 71626 |
| 2 | unsupported: op 0x1411 no handler | 66704 | 71712 |
| 2 | unsupported: op 0x1410 no handler | 66734 | 71734 |
| 2 | diff 0c13 | ops - | 67991 | 78242 |
| 2 | diff EthInput 0e** | ops 0x120 | 68625 | 68690 |
| 2 | diff EthInput 0e** 0910 0922 0923 0924 | ops - | 69302 | 77915 |
| 2 | diff EthInput 0e** 0901 0902 0910 0916 0920 0922 0923 0924 | ops - | 72175 | 92262 |
| 2 | diff 0701 0702 0703 0704 0706 0901 0a06 | ops 0x701 | 73263 | 73272 |
| 2 | diff 0607 0609 060e 0901 0a06 | ops 0x606 | 76337 | 111934 |
| 2 | diff 0603 0607 0609 060e 060f 0612 0901 0a06 | ops 0x606 | 80448 | 80449 |
| 2 | diff EthInput 0e** 0003 0004 0005 0101 0102 0103 010a 0117 011d 011e 0901 0a06 1101 1102 1104 | ops 0x10f | 81825 | 102871 |
| 2 | diff 0901 0902 0910 0916 0920 0922 0923 0924 | ops - | 83661 | 109495 |

### Distinct cause signatures (exact family:category sets): 398

| blocks | status | op types | differing rows (family:key-length:category) | first | last |
|---|---|---|---|---|---|
| 3188 | diff  | - | 0e0d:only-official 0e0e:only-official 0e0f:only-official 0e10:only-official | 66392 | 113341 |
| 1975 | diff  | - | 0e01:only-official 0e05:only-official 0e0d:only-official 0e0e:only-official | 66398 | 95086 |
| 1211 | diff  | - | 0e01:only-official 0e05:only-official 0e0d:only-official 0e0e:only-official 0e11:only-official | 95099 | 113342 |
| 188 | diff  | - | 0e01:only-official 0e05:only-official 0e0d:only-official 0e0e:only-official 0e0f:only-official 0e10:only-official | 66501 | 94817 |
| 156 | diff  | - | 0e01:only-official 0e05:only-official 0e0d:only-official 0e0e:only-official 0e0f:only-official 0e10:only-official 0e11:only-official | 95329 | 113316 |
| 154 | diff  | - | 0e0d:only-official 0e0e:only-official | 66393 | 112601 |
| 136 | diff  | - | 0901:only-ours 0902:value-differs 0910:value-differs 0912:only-ours 0913:only-ours 0916:only-ours 0920:only-ours 0922:only-ours 0923:only-ours 0924:only-ours | 66430 | 112366 |
| 64 | unsupported unsupported: MarkClean part-way through a day with no Attest | - | 0612:only-official 0708:only-official 0911:only-official 0912:only-official 0923:only-official 0924:only-official 0928:only-official 0a06:only-official 0a07:only-official 0c10:only-official 0c11:only- | 66458 | 112385 |
| 46 | diff  | 0x901 | 0003:only-ours 0004:only-ours 0005:only-ours 0901:only-official 0901:only-ours 0901:value-differs 0905:only-official 0906:only-official 0a06:value-differs 1101:only-official 1102:only-official 1104:on | 61249 | 109200 |
| 32 | diff  | - | 1214:only-official | 106582 | 106668 |
| 22 | diff  | - | 0e01:only-official 0e05:only-official 0e0d:only-official 0e0e:only-official 0e0f:only-official 0e10:put-vs-delete | 66399 | 66425 |
| 20 | unsupported unsupported: MarkClean part-way through a day with no Attest | - | 0911:only-official 0912:only-official 0923:only-official 0924:only-official 0928:only-official 0a06:only-official 0a07:only-official 0c10:only-official 0c11:only-official 0c12:only-official 0c15:only- | 66466 | 112393 |
| 19 | unsupported unsupported: MarkClean part-way through a day with no Attest | - | 0911:only-official 0912:only-official 0923:only-official 0924:only-official 0928:only-official 0a06:only-official 0a07:only-official 0c10:only-official 0c11:only-official 0c12:only-official 0c15:only- | 66468 | 112398 |
| 18 | diff  | - | 0c17:value-differs | 60403 | 112074 |
| 17 | diff  | - | 0901:only-ours 0902:value-differs 0910:value-differs 0912:only-ours 0913:only-ours 0916:only-ours 0916:value-differs 0920:only-ours 0922:only-ours 0923:only-ours 0924:only-ours | 66431 | 112356 |
| 17 | diff  | - | 0901:only-ours 0901:value-differs 0902:value-differs 0910:value-differs 0912:only-ours 0913:only-ours 0916:only-ours 0916:value-differs 0920:only-ours 0920:value-differs 0922:only-ours 0923:only-ours  | 69300 | 112359 |
| 17 | diff  | 0x701 | 0e0d:only-official 0e0e:only-official 0e0f:only-official 0e10:only-official | 78858 | 109399 |
| 16 | diff  | 0x606 | 0e0d:only-official 0e0e:only-official 0e0f:only-official 0e10:only-official | 67821 | 110942 |
| 15 | diff  | - | 0901:only-ours 0901:value-differs 0902:value-differs 0910:value-differs 0912:only-ours 0913:only-ours 0916:only-ours 0920:only-ours 0922:only-ours 0923:only-ours 0924:only-ours | 77918 | 109482 |
| 14 | diff  | 0x903 | 0901:value-differs 0a06:value-differs | 63352 | 109202 |
| 14 | diff  | 0x701 | 0e01:only-official 0e05:only-official 0e0d:only-official 0e0e:only-official | 68320 | 91438 |
| 13 | unsupported unsupported: MarkClean part-way through a day with no Attest | - | 0612:only-official 0708:only-official 0901:only-official 0911:only-official 0912:only-official 0923:only-official 0924:only-official 0928:only-official 0a06:only-official 0a07:only-official 0c10:only- | 75379 | 112380 |
| 12 | diff  | 0x103 | 0901:value-differs 0a06:value-differs | 61509 | 97557 |
| 11 | diff  | 0x102 | 0901:value-differs 0a06:value-differs | 62264 | 106428 |
| 11 | diff  | - | 0708:value-differs 0922:only-ours 0923:only-ours 0924:only-ours 0928:value-differs | 69309 | 112370 |
| 11 | unsupported unsupported: MarkClean part-way through a day with no Attest | - | 0612:only-official 0708:only-official 0911:only-official 0912:only-official 0923:only-official 0924:only-official 0928:only-official 0a06:only-official 0a07:only-official 0c10:only-official 0c11:only- | 75376 | 112376 |
| 11 | unsupported unsupported: MarkClean part-way through a day with no Attest | - | 0612:only-official 0708:only-official 0911:only-official 0912:only-official 0923:only-official 0924:only-official 0928:only-official 0a06:only-official 0a07:only-official 0c10:only-official 0c11:only- | 77928 | 112388 |
| 10 | diff  | - | 0910:value-differs 0922:only-ours 0923:only-ours 0924:only-ours | 66434 | 112367 |
| 10 | diff  | 0x901 | 0e0d:only-official 0e0e:only-official 0e0f:only-official 0e10:only-official | 68026 | 97955 |
| 10 | unsupported unsupported: MarkClean part-way through a day with no Attest | - | 0612:only-official 0708:only-official 0901:only-official 0911:only-official 0912:only-official 0923:only-official 0924:only-official 0928:only-official 0a06:only-official 0a07:only-official 0c10:only- | 69312 | 109498 |
| 9 | diff  | 0x10f | 0102:value-differs 0901:value-differs 0a06:value-differs | 61265 | 101617 |
| 9 | unsupported unsupported: MarkClean part-way through a day with no Attest | - | 0612:only-official 0708:only-official 0911:only-official 0912:only-official 0923:only-official 0924:only-official 0928:only-official 0a06:only-official 0a07:only-official 0c10:only-official 0c11:only- | 69311 | 112379 |
| 9 | unsupported unsupported: MarkClean part-way through a day with no Attest | - | 0612:only-official 0701:only-official 0703:only-official 0704:only-official 0708:only-official 0709:only-official 0911:only-official 0912:only-official 0923:only-official 0924:only-official 0928:only- | 69318 | 95157 |
| 9 | unsupported unsupported: MarkClean part-way through a day with no Attest | - | 0612:only-official 0708:only-official 0911:only-official 0912:only-official 0923:only-official 0924:only-official 0928:only-official 0a06:only-official 0a07:only-official 0c10:only-official 0c11:only- | 69327 | 112386 |
| 9 | unsupported unsupported: MarkClean part-way through a day with no Attest | - | 0911:only-official 0912:only-official 0923:only-official 0924:only-official 0928:only-official 0a06:only-official 0a07:only-official 0c10:only-official 0c11:only-official 0c12:only-official 0c15:only- | 69335 | 112395 |
| 9 | diff  | 0x401 | 0901:value-differs 0a06:value-differs | 101647 | 112859 |
| 8 | diff  | 0x10f | 0003:only-ours 0004:only-ours 0005:only-ours 0101:only-ours 0102:only-ours 0103:only-ours 010a:only-ours 0117:only-ours 011d:only-official 011e:only-official 0901:value-differs 0a06:value-differs 1101 | 74909 | 103041 |
| 8 | unsupported unsupported: MarkClean part-way through a day with no Attest | - | 0612:only-official 0701:only-official 0703:only-official 0704:only-official 0709:only-official 0911:only-official 0912:only-official 0923:only-official 0924:only-official 0928:only-official 0a06:only- | 77930 | 100896 |
| 7 | unsupported unsupported: MarkClean part-way through a day with no Attest | - | 0612:only-official 0708:only-official 0901:only-official 0911:only-official 0912:only-official 0916:only-official 091f:only-official 0920:only-official 0923:only-official 0924:only-official 0928:only- | 69331 | 98030 |
| 6 | unsupported unsupported: SETTLEMENT_REQUEST of a bare key (no principal) | 0x609 | 0202:only-official 0601:only-official 060a:only-official 0901:only-official 0911:only-official 0912:only-official 0a06:only-official 0a07:only-official 0c10:only-official 0c11:only-official 0c12:only- | 61482 | 108540 |

