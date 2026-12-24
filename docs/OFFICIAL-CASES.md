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

## Ops covered (0.3.42 + this change)

| op | cases | official files followed | real block |
|---|---|---|---|
| 0xa01 FEE_SPONSOR_SET (rule 11+) | 8 executed, 3 balance/expiry/principal refusals, 12 step-6 refusals, per rule 11 and 19 | `chain-tx/src/sponsor.rs`, `chain-exec/src/handlers/sponsor.rs`, `held_money.rs` | one on chain at 76,466, outside replayable state |
| 0xa02 FEE_SPONSOR_REVOKE | ok, other wallet, unknown id, zero id, partly used, nothing held | same | none replayable |
| 0x610 DECISION_CREATE (rule 7+) | controller, role grant (open and expiring and expired), not a manager, unknown wave, wave closed, stale version, decision limit, absent groups, REP category and creditor, 26 step-6 refusals | `chain-tx/src/decision_ops.rs`, `chain-exec/src/handlers/lifecycle.rs`, `typed/waves.rs` | 91,231, outside |
| 0x603 DECISION_OPEN | ok, unscheduled, unknown, wave closed, not a manager, stale, published, first result passed, credit refusal | same | 91,239, outside |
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

## Not done yet (no handler)

Not routed in `tx_exec` either (prefetch keys for the new ops), so a block holding one of the ops above still ends in `unsupported` in the replay driver; the handlers run through `exec::run::apply` only.
Ops without a handler: 0x801..0x804 (PTDH), 0x114, 0x1401, 0x1407, 0x140c, 0x1410, 0x1411, the rule 15..19 pairs, escrow 0xb01..0xb05.
