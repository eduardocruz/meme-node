# Official answer key: the 6529 Validator's own executor, run offline

Purpose: for a block and a starting state, see the exact writes (family, key, value) the OFFICIAL block executor produces, and compare them with
`meme-node execute`, so a mismatch is reported as the first differing row instead of a root mismatch.

What it is: `tools/official-harness` (Rust, Apache-2.0) links the official library crates `chain-block`, `chain-exec`, `chain-state`, `chain-tx`
and `chain-econ` (https://github.com/6529-Collections/6529-validator, Apache-2.0, v0.31.18, commit bd0c606) as path dependencies and calls the node's
own block entry (`chain_block::frame::build_block`: slot processing, system work, SYSTEM / VOTES / AUTH / FAULTS / TXS, end of block, state commitment).
It never starts a node, opens no socket, holds no key and reads no chain folder. The official release binaries (`validator`, `validator-app`,
`lyrebird`) are never built or run here. The full node crates (libp2p, tor) are not needed: the five crates above build in about two minutes.

## Licence and attribution

The harness is original code (Apache-2.0, SPDX line in `src/main.rs`). No official file is copied into this repository (`tools/official-harness/NOTICE`).
The official source is cloned next to it (`tools/official-harness/official`, git-ignored). If a file of it is ever copied here, keep its licence header and
carry its NOTICE.

## Build

```
git clone --depth 1 https://github.com/6529-Collections/6529-validator tools/official-harness/official   # 366 MB; any path works if you edit Cargo.toml
CARGO_TARGET_DIR=/tmp/official-target cargo build --release --manifest-path tools/official-harness/Cargo.toml  # toolchain 1.96.0 (the clone's rust-toolchain.toml)
```

Disk: the official clone 366 MB, build output 332 MB (`/tmp/official-target`), a `meme-node` release build for the comparison 299 MB. Delete the targets when done.
Build time: 1 m 53 s for the harness and the official crates on 4 vCPUs.

## Run

Inputs (all public, from this repository and the data branch of the private spec repo): the pinned seed `testdata/state-full/state-snapshot-37414.snap.gz`
(`6529STATE1`: records key to value, loaded into the official `chain_state::State`), the exported bodies `spec/data/bodies-all/*.txt.gz` (`tools/dump_bodies.py`
format: a block is `4103 0001 | 4101 0001 | header | 4102 | body`; the dump over-reads the body by the 2 schema bytes, which the harness trims),
`canonical-chain.txt`, the release schedule `testdata/state-full/schedule-v1-v19.bin` (byte for byte the official `crates/chain-node/release/schedule.bin`), and the
genesis files (`testdata/genesis/roster`, `genesis.hashes`; the genesis `schedule` file is entry 0 alone, re-encoded from the schedule and checked against the pinned hash).

```
sh tools/official-harness/run.sh 40709 --quiet                     # blocks 37415..=40709, one line at a mismatch and a summary
sh tools/official-harness/run.sh 40000 --dump-h 40000 --dump-dir /tmp/ak   # + /tmp/ak/official-ops-40000.jsonl: [key_hex, value_hex|null] per write
```

`run.sh` takes its inputs from `SRC` (default `/mnt/project-files/scratch/src`, a clone of this repo as `meme-node` and of the spec data branch as `spec-data`) and the binary
from `HARNESS`; everything is a flag of the binary (see `opts()` in `src/main.rs`): `--snapshot --bodies --schedule --canonical --genesis
--roster-json --to --tdh-real --tdh-weights --tdh-dummy --identities --waves --dump-h --dump-dir --quiet`. Per block it prints the predicted `state_root`, the header's, MATCH or
DIFF, the write count and the writes by family (`0c12:71p0d` = 71 puts, 0 deletes). `--dump-h H[,H..]` writes the block's full write set (hex only, no interpretation).
At the first DIFF or error it stops (and still dumps that block). `--identities FILE --waves FILE` (the private import files, never committed) are accepted and hash-checked by
the official start check (`chain_exec::import::verify_files`) and handed to system work, where the import step reads them.

## Diff against `meme-node execute`

```
EXEC_OPS_DUMP_H=40709 EXEC_OPS_DUMP=/tmp/ak/ours-ops-40709.jsonl meme-node execute --data <spec/data> --state-dir <new dir> --from 37414 --to 40709
python3 scripts/diff_official.py /tmp/ak/official-ops-40709.jsonl /tmp/ak/ours-ops-40709.jsonl --first 10
sh tools/official-harness/compare.sh 40709            # all three steps
```

`scripts/diff_official.py` prints `family:key-length` with counts of `equal`, `value-differs`, `only-official`, `only-ours`, `put-vs-delete` and, with `--first N`, the
first N differing rows as family, category, the first differing byte offset and the two value lengths. Never a key or a value, so no wallet appears. Exit status 1 when the sets differ.

## What it has validated (2026-12-23)

* The seed: the official `State` loaded from the snapshot plus the `Beside` lists folded from the canonical bodies 1..=37414 (`end::history_leaf`, the daily cycle roots)
  reproduces the real header `state_root` of block 37414 (`08e0f0b4...0847`). So the state loader, the tries, the commitment and the schedule are right.
* Blocks 37,415..=40,720 (3,306 blocks, 3 days, 4 day rolls, roster fixes, daily TDH applies, the settle, the first AUTH and TXS blocks): the official
  executor's predicted `state_root` equals the header's for every one (`executed 3307, state_root matched 3306/3307`; the one DIFF is 40,721, below).
* Write-set comparison with `meme-node execute`: block 40,000: 240 of 240 rows equal. Block 40,709 (1,082 writes, TXS, AUTH, vesting): 1,082 equal and 1 row only in ours
  (`0c21`, 34-byte key; both reach the real root, so it is a write that does not change the state: the first real finding of the differ).
* The two private import files (identities 7,217,447 bytes, waves 595,476 bytes, `/mnt/project-files/private/genesis/`, mode 600) pass the official start check against the schedule's hashes.

## What blocks it

1. **TDH day lists.** The official executor reads, per day, the full wallet leaf list (cid, identityTDH, walletTDH, wallet count), the change list, the pair list and the actor list
   (`chain_exec::tdh::TdhInputs`), checked against the roots in `TdhDay[N]`. The repository holds real wallet-leaf lists for days 20787..20791 only
   (`tdh-wallet-leaves-own-*`); for 20784..20786 it holds derived per-account weights (`tdh-account-weights-*`, 20786 also all 11,198 wallets, "derived, not checked against chain"),
   no cids, no change, pair or actor lists for any day. The harness fills the gap with `--tdh-weights` (a leaf per wallet of its own cid) and `--tdh-dummy` (the change list is
   addresses no record names, no pair joined, no actor): every use is counted and printed (`TDH substitutes used N`). That is enough through block 40,720 and no further:
   **block 40,721 (the day-roll block after the TDH day 20786 apply) DIFFERS**: the official writes 213 rows; against `meme-node execute`, which reaches the real root, 210 are equal, `0c12`
   (34-byte key) and `0c16` (2-byte key) are only in the official set and `010d` (the binding scan's singleton) differs in value (official: scan idle, zeros; ours: a live cursor).
   The most likely cause is the substituted change / pair / actor lists (the binding scan reads the change list), not the executor, but that is not proven: it needs the real lists of
   days 20785 and 20786 (the validator's own day files `days/20785.bin`, `20786.bin`, and the actor and pair lists), which the Mac export does not hold.
2. **No later state.** The only state in the repository is the seed 37414. Everything past 40,720 (the identity import at 46,328, the range 43,511..43,520, the waves import, 46,363 and
   on) needs a state at, or after, the TDH blocker; a kept Watcher snapshot (`~/.meme-watcher/kept-snapshots/<h>/state.snap.gz`, `6529STATE1`) plus the day lists of its day would do:
   the harness loads any snapshot (`--snapshot`) but needs `--from`-style Beside lists for it (today it folds them from the bodies up to the snapshot height, which works for any height
   whose bodies 1..=h are in `--bodies` and canonical).
3. **Signatures are not checked.** BLS verification is a stub that accepts everything (the blocks are the chain's own); `Native` secp256k1 / Ed25519 / P-256 are the official ones.
   A block that carried a bad signature would not be flagged here.
4. **Roster lists.** The list of the seed's day (20784) comes from `roster-current-20784.json` (weights and flags) plus the BLS keys in the state's `0c13` records, and is verified with the
   official `roster::verify_list` against the state's Roster record before the run; every later list is the one the official fix produces.

## Does it replace `meme-node`?

No: it is a second implementation to compare with, offline and on the pinned data. Where it matches the header (37,415..=40,720) it confirms the row-level behaviour of the official
code for that range; where it cannot be fed (blocker 1) it says nothing. It never touches the private import files beyond reading them in memory.

## Update (0.3.35): running from a snapshot of our own state; the blocker of 40,721 is gone from 46,363 on

From the snapshot of our state at 46,362 (replay 37,414 to 46,362; `examples/state_to_snapshot.rs`) the harness runs 46,363..=47,659 with `TDH substitutes used 0`: the day lists 20787..20791 are the validator's own
(`--tdh-real tdh-wallet-leaves-own-<day>.json`), the change / pair / actor lists are only read by the daily apply of a day whose own list is not held (none here), and every `state_root` equals the header's (1,297 of 1,297).
Flags used: `--snapshot s46362.snap.gz --canonical <spec-main>/spec/data/canonical-chain.txt` (the data branch's copy ends at height 42,391; the snapshot's chain is folded from the bodies 1..=46,362) and
`--roster-json` with the roster lists of days 20784, 20786, 20787, 20788 (a comma list since this version; lists that do not verify against the state are skipped). The first use (46,363, 46,364, 46,377, 46,380, 46,391,
46,451) found five differences in `meme-node execute`, all in docs/EXECUTOR.md 15y. A snapshot of our 54,962 state reproduces the header root of 54,962 in the harness; 54,963 needs the day-20791 roster list.

## Update (0.3.37): the day-20791 roster list is rebuilt from our own state; the harness runs 54,963..=55,539

`--roster-resume <exec-resume.json> --roster-resume-days 20791` (`ROSTER_RESUME=...` for `run-from.sh`): the list of a day the export does not hold is rebuilt from the resume file of OUR executor (key ids, weights, activity) and the state's `0c13`
records (account, pubkey), `first` = the account is not in the previous day's roster, and is used only if the official `roster::verify_list` accepts it against the state's Roster record. From our 54,962 snapshot the official executor then
matches the header `state_root` of all 577 blocks 54,963..=55,539 (the first 0x113 IDENTITY_MERGE at 54,963, the queue at 54,964 / 54,965, the reserve's payback). It found the two differences of docs/EXECUTOR.md 16a.

## Synthetic differential (made-up state; not a real block)

Where no real block exercises a step, the harness runs the official function on MADE-UP state and `meme-node` is compared with it. `tools/official-harness/src/bin/synthdump.rs` (build it like the other bins, `cargo build --release --bin synthdump`) prints, per scenario, the base records (hex), the official result and the official write set; the output is kept in `data/official-synth-ptdh.json` and `tests/official_synth.rs` runs our `ptdh_row` code on the same base records. Scenarios: `ptdh::own::scan_cut` for each matter (live grant, a cut that empties the summary, an ENDED grant, another grantor's grant, a session key's id, a wallet's rating), `ptdh::credit::credit` of a voter holding a PtdhHolder with Out / In terms and a receiving mask at several `need` values, `room_reads`, and the no-summary case (28 scenarios, all equal).

Wording used in the docs: **matches answer key (synthetic)** = equal to the official function on this made-up state; **verified on real blocks** = replayed against a real header root. The first never implies the second. Everything in docs/EXECUTOR.md 16d is the first kind only. The made-up records use the layouts of the official `typed/ptdh.rs`; if the real chain's layout differed the fixture would not show it.


Book and settle (`tests/official_synth_book.rs`, data `data/official-synth-book.json`, made by the `synthbook` bin): 31 scenarios for `ptdh::book`/`end`/`mask`, the queue consumer and `ptdh::settle::step_capped`, plus the P65 prices, the cooldown item cost per rule and the ptdh unit prices. Matches the official code on made-up state; verified on real blocks: none.

## Simulated rule-set activation (rule 20, 0.3.76)

`tools/official-harness/src/bin/synthactivate.rs` has the official code (PR #34 head 83ea6f4) build EMPTY blocks from a real kept state across slot 133,920; `examples/synth_check.rs` runs the same blocks through the Watcher's executor from the same seed and compares every state root. Run of 0.3.76: 22,023 blocks (113,347 to 135,369, slots 117,678 to 139,700, one block a slot), all equal, including the switch, the day rolls and the first two `RosterHandover` records.
This is "matches the answer key (synthetic)", not "verified on real blocks". The blocks carry no transactions and no votes; TDH day lists after day 20,811 repeat that day's; and the seed's candidate rows (0x0c15, last vote time) were moved forward, because in a chain with no votes every lease lapses at once and the Watcher drains all lapsed candidates in one block where the official code spreads them over several (a known gap, not specific to rule 20). `SYNTH_PATCHED=1` lets the harness accept such a seed.

## Rule 20 for the operations already executed (0.3.77)

Against PR #34 head af25e90 (only tests and docs differ from 83ea6f4; not merged into the official main, still bd0c606).

* `opcase <schedule-v1-v20.bin> rule20` runs every case family under rule 20: the cases outside NFT ops are equal in `tests/official_cases.rs`.
* `envdump` now covers rule 20 (and 20 with the approvals gate open): 561,616 envelope answers, no difference, and the official answers on that grid are the same under 19 and 20.
* `SYNTH_TXS=133880,133930 SYNTH_PATCH_OUT=<kept dir> SYNTH_PATCHED=1 synthactivate ...` puts signed transactions of seeded test wallets into blocks on both sides of the switch; `synth_check` on the patched seed: 16,283 of 16,283 blocks equal. Ops in them: 0x901 (ok and 0x1007), 0x101, 0x120 (refused), 0x201.

All "matches the answer key (synthetic)", not "verified on real blocks".

Known differences found on the way, not specific to rule 20: HANDLE_CLAIM does not check the identity's TDH against `handleMinTdh` (official refuses with 0x2132), and a bare wallet's transfer above its balance stops the block as unsupported.

## NFT ops at rules 19 and 20 (0.3.78)

0x1405, 0x1407..0x140a, 0x140c, 0x1410, 0x1411, 0x1413 (`exec::nft`, `exec::market`).

* `tests/official_cases.rs`: the NFT case families at rules 19 and 20 are equal to the official handlers, except 7 cases whose body uses a value only the newer step 6 admits (`GAPS`; `tx_exec` reports such a transaction as unsupported).
* Simulated switch with transactions (`SYNTH_TXS=133880,133930`): each side of the switch also creates a collection, two works, pooled and numbered classes, accepts and refuses a draft, mints (to signed and unsigned wallets), transfers and burns: 16,283 of 16,283 blocks equal.
* Still a named gap from rule 19: a class with a seed, an identity binding or a supply rule other than FIXED; a seeded CLASS_ADD; every new form of these ops (opVersion 2 and 3).

"Matches the answer key (synthetic)", not "verified on real blocks".


## Thirty days of scheduled items, NFT receipts, refused bare transfers (0.3.81)

Seed: the kept state of height 113,346. Its queues held 152 expiry items (GRANT_END 75, PENDING_EXPIRE 51, HANDLE_COOLDOWN_END 19, CONTROL_DUE 6, SPONSOR_END 1) and one ORDER_END (due March 2027); no receipt, champion, outbox or champion-notice item.

* `SYNTH_PATCHED=1 SYNTH_CAND_MS=1802217600000 SYNTH_PATCH_OUT=<kept dir> synthactivate <seed> ... 117678 217440 8 "133919,133920,133921" out.jsonl`, then `synth_check`: 12,474 of 12,474 blocks equal. One block every 4 minutes up to 28 January 2027, so every item due by then ran. (A step of 10 slots or more counts as a halt and writes HaltClock.)
* With `SYNTH_TXS=133880` to slot 224,000: 13,319 of 13,319 equal. It includes two NFT receipts opened at rule 19 and returned by RECEIPT_END 30 days later under rule 20.
* Every slot to 133,950 with three more bare-wallet transfers (above the balance, above it only after the fee reservation, to itself): 16,273 of 16,273 equal.
* Found by the first run and fixed: a missed slot of an earlier day adds its committee weight to that day's AwardDay, not to the new one.

"Matches the answer key (synthetic)", not "verified on real blocks". The queue kinds 0x0f23, 0x0f39, 0x0f54 and 0x0f88..0x0f8e, outbox ends and champion notices (queue 3) are only made by operations the Watcher does not run, so it stops at such a transaction first; an item of one of these kinds is still a named gap.

Refusing a draft of three classes (0.3.83): `SYNTH_TXS=133870,133930`, rules 19 and 20, 16,298 of 16,298 blocks equal. "Matches the answer key (synthetic)".
