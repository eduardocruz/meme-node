# OFFICIAL-CASES: per-op differential cases against the official handlers (made-up inputs)

Source: the official validator 0.31.18 (https://github.com/6529-Collections/6529-validator, commit bd0c606, Apache-2.0, Copyright 6529 Collections). Nothing official is copied; the handlers are re-expressed
and each cites the official file it follows.

## Two levels of "done", kept apart

* **Matches the official handler on made-up inputs (synthetic).** `tools/official-harness/src/bin/opcase.rs` builds the official `chain-tx` / `chain-exec` crates offline (feature `test-utils`, seeded test
  wallets, no key of anyone), makes a small synthetic state per case, signs a transaction, and runs the OFFICIAL admission (`admit_signed_at`, steps 1..8) and handler (`execute_signed`). It prints one JSON
  line per case: the starting rows, the answer (rejected at step 6 with code and detail, or executed with code, detail, opWork, handler bytes) and the rows the handler changed.
  `data/official-op-cases.json.gz` holds the lines; `tests/official_cases.rs` replays each through `exec::run::apply` and compares status, code and detail, `work == opWork`, `growth == handlerBytes` and every
  changed row (the nonce and receivable envelope rows excluded). `OFFICIAL_CASES_REPORT=1` prints differences and a summary by kind.
* **Verified on real blocks.** Only a replay of blocks that contain the op, with the state and headers matching the chain's, counts. **None of the ops below is verified on a real block**: the replayable
  range (37,414..55,539) holds none of them. They stay "handler, synthetic" in the tables.

## Ops covered (0.3.42 + escrow and ASSET_CREATE)

| op | cases | official files followed | real block |
|---|---|---|---|
| 0xa01 FEE_SPONSOR_SET (rule 11+) | 8 executed, 3 balance/expiry/principal refusals, 12 step-6 refusals, per rule 11 and 19 | `chain-tx/src/sponsor.rs`, `chain-exec/src/handlers/sponsor.rs`, `held_money.rs` | one on chain at 76,466, outside replayable state |
| 0xa02 FEE_SPONSOR_REVOKE | ok, other wallet, unknown id, zero id, partly used, nothing held | same | none replayable |
| 0x610 DECISION_CREATE (rule 7+) | controller, role grant (open and expiring and expired), not a manager, unknown wave, wave closed, stale version, decision limit, absent groups, REP category and creditor, 26 step-6 refusals | `chain-tx/src/decision_ops.rs`, `chain-exec/src/handlers/lifecycle.rs`, `typed/waves.rs` | 91,231, outside |
| 0x603 DECISION_OPEN | ok, unscheduled, unknown, wave closed, not a manager, stale, published, first result passed, credit refusal | same | 91,239, outside |
| 0xb01 ESCROW_CREATE (rule 11+) | controlled (partly, fully, empty funded; principal controller, absent and held principal; refundTo; short balance; deadline passed at execution), prize (open, full, absent / draft / too-late decision), 24 step-6 refusals | `chain-tx/src/escrow.rs`, `chain-exec/src/handlers/escrow.rs`, `typed/escrow.rs`, `held_money.rs`, `work/escrow.rs` | none on chain |
| 0xb02 ESCROW_FUND | ok, to the target, overbooked, not the funder, unknown, active, past the deadline, short balance, retired asset | same | none |
| 0xb03 ESCROW_RELEASE | controller (address, principal), other wallet, not funded, past deadline, again, unknown; prize decided, tied rank, absent entry, not decided, result skipped, partly funded | same | none |
| 0xb04 ESCROW_REFUND | after / before the deadline, refundTo another, after release, empty; prize result skipped, still open, open after the deadline, decision gone, active and decided | same | none |
| 0xb05 ESCROW_CANCEL | funder while funding, controller while funding / active, funder while active, past deadline, after release; prize while funding / active | same | none |
| 0x1401 ASSET_CREATE (rule 12+) | capped, capped without supply, fixed, second wallet, cid, 11 step-6 refusals | `chain-tx/src/asset_ops.rs`, `chain-exec/src/handlers/asset.rs`, `typed/{awards,assets}.rs` | one on chain, outside replayable state |
| 0x611 DECISION_ARCHIVE | draft, published (not due, due), ended, archived, designated, wave closed, granted manager (draft and published), not a manager, stale, unknown, disposition | same | 77,724, outside |

The admin-group branch of `isManager` reuses `submission::is_member` (the 0.27.1 model) and is not in the cases (no group state is built); a note is recorded when it runs.

## What changed in the support code

* `data/op-schema-official.json` is the official registry (137 ops, dumped by `schemadump`). `opschema::schema()` overlays it on `testdata/op-schema.json`: ours has 61 ops, 59 identical to the official,
  2 different (0xa01 / 0xa02 were the P40 draft form, now replaced); 76 ops that had no schema now decode (0x126-8, 0x140-2, 0x210/1, 0x505-0x515, 0x60b/c, 0x801-4, 0x909, 0xb01-5, 0xd01/2/8-c, 0x1001.., 0x1101,
  0x1134-7, 0x1301/2/4, 0x1401-0x1415, 0x1430, 0x1501-4). Struct types had no differences.
* `src/exec/later.rs` is the fall-through for ops added after 0.3.42 (base work, step 6, dispatch), so new handlers do not collide with edits to `check.rs` / `run.rs` / `mod.rs`.
* Rule constants of the release schedule (identical over rules 1..19): maxDecisionsPerWave 64, maxEntriesPerAuthor 255, minGapMs 3,600,000, maxGapMs 6,307,200,000,000, maxTimeLockMs 2,592,000,000,
  maxLivePauses 16, maxActiveEntries 1,024, maxVoteAbs 2^53-1 (`opcase <schedule> rules`).
* Finding: `r7::is_manager` always meters one read first; the official `Reader::is_manager` does not read when the signer is the wave's controller. The decision ops use their own `manages` with the controller
  shortcut (matches the official work); `r7::is_manager` is left alone (its replay-verified paths).

## Running

```
# official side (needs the official clone; /tmp/claude-0/hb is a copy of tools/official-harness/Cargo.toml with an absolute official path, src symlinked)
cd /tmp/claude-0/hb && CARGO_TARGET_DIR=/tmp/claude-0/official-target cargo build --release --bin opcase
/tmp/claude-0/official-target/release/opcase testdata/state-full/schedule-v1-v19.bin > cases.jsonl && gzip -9 -c cases.jsonl > data/official-op-cases.json.gz
# ours
cargo test --release --test official_cases
```

## Routed in tx_exec

0xa01, 0xa02, 0x603, 0x610, 0x611, 0xb01..0xb05 and 0x1401 are routed: `tx_exec` hands `exec::later::wants` (prefetch keys) and the handler through `exec::run::apply` (`later::dispatch`), so a block holding one of them no longer ends in
`unsupported`. `tests/official_cases.rs` also runs every synthetic case of a routed op on a store holding only the keys `later::wants` lists and requires the same answer and writes (a missed key reads as absent), so the prefetch
lists are checked against all 466 cases, not only the handlers. This is still "matches the official handler on made-up inputs": no block of the replayable range holds any of these ops. Cloud replay 37,414..55,539 is unchanged (18,125/18,125).
`assetCreateFee` is 0 at every rule 1..19 (`opcase <schedule> rules`), so ASSET_CREATE pays no fee; a non-zero fee would need the FEE_POOL write. A prize's ESCROW_CREATE meters 2,585,600 RU of ESCROW_END items, so its cases sign maxWork 5,000,000.
ESCROW_END (queue item 0x0F40, `exec::escrow::end`) is written from the official source with no differential case, and the block-end queue runs no kind 0x0F40 yet: not routed, not compared. 0x0F34 SPONSOR_END runs `exec::sponsor::end` (the effect FEE_SPONSOR_REVOKE's cases cover) at the official flat 53,100; the queue routing has a unit test only. 0x0F3C PENDING_EXPIRE (held transfers, rule 11 on; 35,700) was compared with the official `money::expire_to_address` on the 51 pending credits of a real kept state (height 113,346, one-off run, not a repo test): same state roots.

## Ops pass G2 (claude/fix-ops2-*)

Two different claims, kept apart:

| op | matches official on made-up inputs (opcase, `data/official-op-cases.json.gz`, 1091 cases) | verified on real blocks (teacher-forced, official pre-state, write set and RU) |
|---|---|---|
| 0x1405 COLLECTION_CREATE, 0x1407 WORK_CREATE, 0x1411 CLASS_ADD, 0x1410 CREATOR_ACCEPT (rules 12..18; `exec::nft`) | 351 cases at rules 12, 14, 18 | ok at 65021, 66689, 66696, 66704, 66734, 71626, 71712, 71734 |
| 0x1001 MODEL_REGISTER, 0x1002 MODEL_WITHDRAW (rule 12+; `exec::models`) | 82 cases at rules 12, 19 | ok at 63536 (0x1001); 0x1002 has no real block |
| 0x609 bare, settledHeight = block height (not time) | not in opcase | ok at 61482, 61615, 62683, 67592 and the later bare blocks |
| 0x121 step-6 rule 10+ (`check_delegation`), 0x701 first lane bit | not in opcase | ok at 94401, 94417, 94513, 105980/106079 now only blocked by RATING_SET spend_grant |

Teacher-forced full range 60,141..113,346 with this branch: ok 53,018, diff 139, unsupported 49. Nothing here marks a day verified.

Still no handler (blocks): 0x1408 NFT_MINT (66739), PTDH 0x801 (90999, 93097, 95907, 111519), 0x113/0x114 stepped merge (110617, 110668, 111302, 111328), 0x608 held TDH day lists (104726, 105027), POLICY_SET without 0109 (64977) and multi-sig list (102874), 0x901 principal-bound (73601), queue items 0x0f45 (95090, 103705-7) and 0x0f37 (106572-3), pTDH grant scan (23 blocks), 0x609 settle with entries (71549, 113055), RATING_SET spend_grant / reduction job (105980, 106079, 83674).

## Not done yet (no handler)

Ops without a handler: 0x801..0x804 (PTDH; the official handler is `handlers/ptdh.rs`, and `ptdh_row` is the block-end agent's), 0x114, 0x1407 WORK_CREATE, 0x1410, 0x1411 (`handlers/nft.rs`), 0x140c ORDER_CREATE (`handlers/market.rs`), the rule 15..19 pairs
(except 0x1401 above), the v2/v3 proposal forms. 0x108 / 0x109 / 0x10c are the 0.27.1 model handlers (`exec::proposal`, with gaps) and have no `tx_exec` want-arm yet: they should be rewritten from `handlers/proposal.rs` and compared before they are routed.
Envelope leftovers (rule-18 "feeMode must be 3", keyType 4 / 6, member-approval groups, ethRef, fee mode 1 with a second payer) are untouched.

## Harness build note

Two checkouts that build `tools/official-harness` through different manifest folders share one cargo fingerprint when they share `CARGO_TARGET_DIR`: a stale `opcase` is reused. Delete `release/.fingerprint/official-harness-*/` of the stale unit (or touch and check the binary's mtime) before trusting a rebuild.

## PTDH_GRANT 0x801 (rules 17 and 19)

`opcase` now has `cases_ptdh`: 88 cases per rule (176 in all) covering UNLIMITED and wallet grantees, narrow scope walks, second and third grants, and refusals (end day, targets, grantees, reduce, too many, caps, step 6). The case JSON may carry `"cap"` (the grantor's wallet cap), which `tests/official_cases.rs` feeds to `hooks.rating_cap` because `tx_exec` has no cap(g) (`cap_unchecked`). All 176 match the official handler on status, code, detail, opWork, bytes and rows, and the prefetch list.

## ORDER_CREATE 0x140c, PTDH_REVOKE 0x802, PTDH_END_SET 0x803

opcase now covers rules 14/16/18 market SELL orders (156 cases) and rules 17/19 revoke / end-set (94 cases): 1766 cases in all, every one equal through `exec::run::apply` and the `later::wants` prefetch. Real block 95,033 (ORDER_CREATE, bare signer) equals the official write set and RU 581,050. PTDH_RATE 0x804, the ACTIVE-grant held / ENDED paths, the signed 0x1009 form and the nft lots / seed / identity-binding gaps remain. WAVE_CREATE / group replace: the signer as its own controller is not read (block 91,034). Nothing here marks a day verified.
