# TX-WORK: the official per-op work (opWork) of rules 10..19, compared in bulk with the executor

Written 2026-12-23. Source: the official validator 0.31.18 (https://github.com/6529-Collections/6529-validator, commit bd0c606, Apache-2.0, Copyright 6529 Collections). No official file is copied here;
`tools/official-harness/src/bin/workdump.rs` links the official `chain-tx` crate as a path dependency (like the answer-key harness, docs/OFFICIAL-ANSWER-KEY.md), reads the release schedule
(`testdata/state-full/schedule-v1-v19.bin`) and, for each of its 19 entries, calls `chain_tx::work::base_op_work_in(op, rules)` for every (op code, opVersion) the entry's rule set accepts
(`Rules::accepts_op`). The output is `data/official-op-work.json` (`rule -> "0xOP:version" -> work | null`, 1,122 rows; `null` = accepted, work depends on the tx). It holds no state, no keys, no wallets.

```
cd tools/official-harness      # Cargo.toml as in the answer-key docs (official clone next to it)
CARGO_TARGET_DIR=/tmp/claude-0/target-shared cargo build --release --bin workdump
/tmp/claude-0/target-shared/release/workdump ../../testdata/state-full/schedule-v1-v19.bin > /tmp/work.jsonl   # then fold into data/official-op-work.json
```

## What is checked

* `tests/official_work.rs` compares `exec::base_op_work(op, rule)` with the table for every op version 1 we price, rules 6..19 (`OFFICIAL_WORK_REPORT=1` prints every difference and every op we do not price).
  It passes with three documented exceptions, each verified by replay and therefore left as it is: 0x101 and 0x103 from rule 8 (the handler meters the official extra reads itself:
  `h1xx::identity_create` +3,700, `handle_claim` per wallet) and 0x113 (our 104,800 = official start 95,000 + the first entry's 9,800).
* Differences it found and this change fixed (the handlers were written before the official numbers were known; none of these ops is on chain in 54,963..55,539, so replay is unchanged):
  0x105 / 0x106 from rule 9: 32,700 (was 10,700; the 54,114 fit is now `meter_add(154,300)`, same total 294,100); 0x10a from rule 9: 50,800; 0x10b from rule 9: 43,800; 0x108 / 0x109 / 0x10c from rule 10:
  108,600 / 30,700 / 62,900; 0x903 from rule 11: 27,300 (was 10,300); 0x303 from rule 18: 50,100 (was 46,400).
* `exec::official_work` serves the table to the executor: a skipped transaction's reason now carries the official base work (or says the rule set does not accept the op), e.g.
  `unsupported: op 0x801 ... [official rule 12 base work 45700 RU, no handler here]`.

## Rules in the executor

The executor now takes rules 6..19 (`fork_table::MAX_RULE`, `light::exec_check::EXEC_RULE`, `tx_exec::block_rule`, `execute::run`'s schedule): the schedule entries of rules 12..19 are the public validator's
(`fork_table::SCHEDULE_V19`), so the schedule root and the rule word follow the chain. A block of rule 11..19 no longer stops at `unsupported: header rule N`. What it still cannot do is listed in
"Not coded"; each such tx or step ends in a named `unsupported:` and the day goes purple (never verified).

## New op: 0x124 DELEGATION_RENOUNCE (rule 10)

`exec::h1xx::delegation_renounce`, `exec::check::check_renounce`, schema entry 292 (`testdata/op-schema.json`), base work 36,000 (`identity_extras_op_work`), routed for a bare or principal-bound wallet.
The delegate (the signing wallet; step 6 ties the body's `delegate` to the key) deletes the record that names it and its two index rows, 0x2120 if absent; no holder check. Unit test `delegation_renounce`
(`tests/ops_exec.rs`); not verified against a real block (two on chain, 94,799 and 94,802, outside our state range).

## Per-rule delta (ops opened or repriced; "status" = executor today)

| rule | op | name | official base work (RU) | executor | on chain 66,797..110,583 (count) |
|---|---|---|---|---|---|
| 10 | 0x0103 v1 | HANDLE_CLAIM | 62,300 (was 54,900) | routed | 12 (checked) |
| 10 | 0x0108 v1 | ? | 108,600 | handler only |  |
| 10 | 0x0109 v1 | PROPOSAL_APPROVE | 30,700 | handler only |  |
| 10 | 0x010c v1 | PROPOSAL_EXECUTE | 62,900 | handler only |  |
| 10 | 0x0112 v1 | IDENTITY_EXIT | 50,700 | none |  |
| 10 | 0x0113 v1 | IDENTITY_MERGE | 95,000 | routed |  |
| 10 | 0x0114 v1 | IDENTITY_MERGE_STEP | 33,600 | none |  |
| 10 | 0x0122 v1 | DELEGATION_MANAGER_SET | 58,300 | none |  |
| 10 | 0x0123 v1 | DELEGATION_MANAGER_REVOKE | 58,300 | none |  |
| 10 | 0x0124 v1 | DELEGATION_RENOUNCE | 36,000 | routed | 2 (not_yet) |
| 10 | 0x0130 v1 | HANDLE_RELEASE | 56,200 | none | 1 (not_yet) |
| 10 | 0x0131 v1 | PROFILE_STATEMENT_SET | 41,000 | routed | 13 (checked) |
| 10 | 0x0132 v1 | PROFILE_STATEMENT_REMOVE | 41,000 | routed |  |
| 10 | 0x0801 v1 | PTDH_GRANT | 45,700 | none | 3 (not_yet) |
| 10 | 0x0802 v1 | PTDH_REVOKE | 37,000 | none |  |
| 10 | 0x0803 v1 | PTDH_END_SET | 35,700 | none |  |
| 10 | 0x0804 v1 | PTDH_RATE | 73,400 | none |  |
| 10 | 0x1004 v1 | PROVIDER_REGISTER | 35,200 | none |  |
| 10 | 0x1005 v1 | PROVIDER_UPDATE | 22,500 | none |  |
| 10 | 0x1009 v1 | SERVING_GRANT | 22,500 | none |  |
| 11 | 0x0903 v1 | PENDING_CLAIM | 27,300 | handler only | 15 (understood) |
| 11 | 0x0a01 v1 | FEE_SPONSOR_SET | 57,400 | routed (synthetic) | 1 (not_yet) |
| 11 | 0x0a02 v1 | FEE_SPONSOR_REVOKE | 48,800 | routed (synthetic) |  |
| 11 | 0x0b01 v1 | ESCROW_CREATE | 61,100 | routed (synthetic) |  |
| 11 | 0x0b02 v1 | ESCROW_FUND | 50,000 | routed (synthetic) |  |
| 11 | 0x0b03 v1 | ESCROW_RELEASE | 46,300 | routed (synthetic) |  |
| 11 | 0x0b04 v1 | ESCROW_REFUND | 46,300 | routed (synthetic) |  |
| 11 | 0x0b05 v1 | ESCROW_CANCEL | 46,300 | routed (synthetic) |  |
| 12 | 0x0141 v1 | VALIDATOR_SEAT_SET | 43,800 | none |  |
| 12 | 0x1001 v1 | MODEL_REGISTER | 33,600 | none |  |
| 12 | 0x1002 v1 | MODEL_WITHDRAW | 22,500 | none |  |
| 12 | 0x1401 v1 | ASSET_CREATE | 73,000 | routed (synthetic) | 1 (fields_known) |
| 12 | 0x1402 v1 | ASSET_MINT | 65,100 | none |  |
| 12 | 0x1403 v1 | ASSET_BURN | 32,800 | none |  |
| 12 | 0x1405 v1 | COLLECTION_CREATE | 63,200 | none |  |
| 12 | 0x1407 v1 | WORK_CREATE | 57,100 | none | 1 (fields_known) |
| 12 | 0x1408 v1 | NFT_MINT | 53,700 | none |  |
| 12 | 0x1409 v1 | NFT_TRANSFER | 62,400 | none |  |
| 12 | 0x140a v1 | NFT_BURN | 43,900 | none |  |
| 12 | 0x1410 v1 | CREATOR_ACCEPT | 45,100 | none | 1 (fields_known) |
| 12 | 0x1411 v1 | CLASS_ADD | 52,500 | none | 1 (fields_known) |
| 12 | 0x1413 v1 | RECEIPT_ACCEPT | 73,500 | none |  |
| 13 | 0x0d01 v1 | EXTERNAL_CHECKPOINT_SUBMIT | 50,500 | none |  |
| 13 | 0x0d02 v1 | EXTERNAL_INPUT_SUBMIT | 59,200 | none |  |
| 14 | 0x140c v1 | ORDER_CREATE | 448,600 | none | 1 (fields_known) |
| 14 | 0x140d v1 | ORDER_CANCEL | 22,500 | none |  |
| 14 | 0x140e v1 | ORDER_FILL | 247,400 | none |  |
| 15 | 0x0108 v2 | PROPOSAL_CREATE | 108,600 | none |  |
| 15 | 0x0109 v3 | PROPOSAL_APPROVE | 30,700 | none |  |
| 15 | 0x010c v3 | PROPOSAL_EXECUTE | 62,900 | none |  |
| 15 | 0x1010 v1 | CHANNEL_OPEN | varies | none |  |
| 15 | 0x1012 v1 | CHANNEL_CLAIM | varies | none |  |
| 15 | 0x1013 v1 | CHANNEL_CLOSE_COOP | varies | none |  |
| 17 | 0x0142 v1 | PAYMENT_HOLD | 12,200 | none |  |
| 17 | 0x060c v1 | SUBMISSION_EDIT | 76,900 | none |  |
| 17 | 0x1101 v1 | CHAMPION_CREATE | 151,400 | none |  |
| 17 | 0x1134 v1 | STORE_ROOT_SET | 30,700 | none |  |
| 17 | 0x1135 v1 | CHAMPION_UPDATE | 35,400 | none |  |
| 18 | 0x0128 v1 | APPROVAL_PROVE | 66,600 | none |  |
| 18 | 0x0210 v1 | MLS_DEVICE_SET | 54,400 | none |  |
| 18 | 0x0211 v1 | MLS_DEVICE_REMOVE | 37,300 | none |  |
| 18 | 0x0303 v1 | CAPABILITY_REVOKE | 50,100 (was 46,400) | handler only |  |
| 18 | 0x0505 v1 | CURATION_CREATE | 49,100 | none |  |
| 18 | 0x0506 v1 | CURATION_REPLACE | 52,800 | none |  |
| 18 | 0x0507 v1 | CURATION_CLOSE | 44,100 | none |  |
| 18 | 0x0508 v1 | CURATION_ENTRY_SET | 56,900 | none |  |
| 18 | 0x0510 v1 | PRIVATE_GROUP_CREATE | 51,800 | none |  |
| 18 | 0x0511 v1 | KEY_EPOCH_COMMIT | 59,200 | none |  |
| 18 | 0x0512 v1 | KEY_EPOCH_PROPOSAL | 39,600 | none |  |
| 18 | 0x0513 v1 | KEY_EPOCH_REPAIR | 51,800 | none |  |
| 18 | 0x0514 v1 | PRIVATE_GROUP_RESTART | 56,800 | none |  |
| 18 | 0x0515 v1 | PRIVATE_GROUP_PAYER_SET | 43,100 | none |  |
| 18 | 0x060b v1 | DECISION_EXPORT_SET | 52,500 | none |  |
| 18 | 0x0909 v1 | BATCH_TRANSFER | 55,300 | none |  |
| 18 | 0x0d09 v1 | DECISION_EXPORT | 80,100 | none |  |
| 18 | 0x0d0a v1 | DELIVERY_JOB_FUND | 59,000 | none |  |
| 18 | 0x0d0b v1 | DELIVERY_FEE_CLAIM | 35,100 | none |  |
| 18 | 0x0d0c v1 | DELIVERY_JOB_SETTLE | 94,900 | none |  |
| 18 | 0x1301 v1 | BRIDGE_LOCK | 69,200 | none |  |
| 18 | 0x1302 v1 | BRIDGE_BURN | 65,500 | none |  |
| 18 | 0x1304 v1 | BRIDGE_REFUND | 56,600 | none |  |
| 18 | 0x1406 v1 | POWER_RENOUNCE | 52,500 | none |  |
| 18 | 0x140b v1 | CONTENT_SET | 52,500 | none |  |
| 18 | 0x1415 v1 | POWER_CANCEL | 48,800 | none |  |
| 18 | 0x1430 v1 | CONTENT_ACCEPT | 36,500 | none |  |
| 19 | 0x0109 v2 | PROPOSAL_APPROVE | 30,700 | none |  |
| 19 | 0x010c v2 | PROPOSAL_EXECUTE | 62,900 | none |  |
| 19 | 0x0126 v1 | WALLET_DELEGATE_SET | 22,500 | none |  |
| 19 | 0x0127 v1 | WALLET_DELEGATE_RENOUNCE | 22,500 | none |  |
| 19 | 0x0509 v1 | CURATION_POST_SET | 50,800 | none |  |
| 19 | 0x0702 v1 | MIXED_REQUEST | varies | none |  |
| 19 | 0x0906 v1 | SPEND_ALLOWANCE_SET | 18,200 | none |  |
| 19 | 0x0907 v1 | SPEND_ALLOWANCE_REVOKE | 10,300 | none |  |
| 19 | 0x0908 v1 | ALLOWANCE_TRANSFER | 13,200 | none |  |
| 19 | 0x0b06 v1 | HASHLOCK_CREATE | 125,100 | none |  |
| 19 | 0x0b07 v1 | HASHLOCK_CLAIM | 16,800 | none |  |
| 19 | 0x0b08 v1 | HASHLOCK_REFUND | 22,600 | none |  |
| 19 | 0x0b08 v2 | HASHLOCK_REFUND | 22,600 | none |  |
| 19 | 0x0b10 v1 | STANDING_OPEN | 41,600 | none |  |
| 19 | 0x0b11 v1 | STANDING_TOPUP | 13,200 | none |  |
| 19 | 0x0b12 v1 | STANDING_STOP | 14,200 | none |  |
| 19 | 0x0b13 v1 | STANDING_JOIN | 95,000 | none |  |
| 19 | 0x0b14 v1 | STORE_PROVE | 160,000 | none |  |
| 19 | 0x0b15 v1 | STANDING_CLAIM | 1,050,000 | none |  |
| 19 | 0x0b16 v1 | STANDING_LEAVE | 300,000 | none |  |
| 19 | 0x0b17 v1 | STORE_CREATE | 18,200 | none |  |
| 19 | 0x0b18 v1 | STORE_MOVE | 23,700 | none |  |
| 19 | 0x1006 v1 | PROVIDER_BOND_ADD | 87,400 | none |  |
| 19 | 0x1007 v1 | PROVIDER_EXIT | 1,207,400 | none |  |
| 19 | 0x1008 v1 | PROVIDER_BOND_WITHDRAW | 87,400 | none |  |
| 19 | 0x1011 v1 | CHANNEL_TOPUP | 142,200 | none |  |
| 19 | 0x1014 v1 | CHANNEL_CLOSE_START | 142,200 | none |  |
| 19 | 0x1016 v1 | PAY_KEYS_UPDATE | 327,400 | none |  |
| 19 | 0x1018 v1 | DEPOSIT_FUND | 334,800 | none |  |
| 19 | 0x1019 v1 | DEPOSIT_UNLOCK | 127,400 | none |  |
| 19 | 0x101a v1 | DEPOSIT_WITHDRAW | 127,400 | none |  |
| 19 | 0x101b v1 | TICKET_REDEEM | 1,622,000 | none |  |
| 19 | 0x1020 v1 | ANCHOR_POST | 28,600 | none |  |
| 19 | 0x1101 v1 | CHAMPION_CREATE | 161,000 (was 151,400) | none |  |
| 19 | 0x1103 v3 | CHAMPION_ACT | varies | none |  |
| 19 | 0x1103 v4 | CHAMPION_ACT | varies | none |  |
| 19 | 0x1106 v1 | CHARTER_AMEND | 490,500 | none |  |
| 19 | 0x1107 v2 | CONSTITUTION_AMEND | 483,100 | none |  |
| 19 | 0x1108 v1 | FOUNDER_RESIGN | 250,000 | none |  |
| 19 | 0x110a v1 | RUNNER_OPT_IN | 350,000 | none |  |
| 19 | 0x110b v1 | WATCHER_REGISTER | 250,000 | none |  |
| 19 | 0x110c v1 | EXECUTOR_REGISTER | 250,000 | none |  |
| 19 | 0x110d v2 | MANDATE_SET | varies | none |  |
| 19 | 0x1110 v1 | CHAMPION_DISSOLVE | 290,700 | none |  |
| 19 | 0x1112 v3 | KEY_COMMITTEE_RESHARE | varies | none |  |
| 19 | 0x1113 v1 | CHAMPION_VOTE | 104,500 | none |  |
| 19 | 0x1113 v2 | CHAMPION_VOTE | 104,500 | none |  |
| 19 | 0x1114 v1 | CHAMPION_FINDING | 32,300 | none |  |
| 19 | 0x1135 v1 | CHAMPION_UPDATE | 39,100 (was 35,400) | none |  |
| 19 | 0x1136 v1 | CHAMPION_LIST | 61,900 | none |  |
| 19 | 0x1137 v1 | CHAMPION_RELEASE | 33,100 | none |  |
| 19 | 0x1404 v1 | ASSET_CONFIGURE | 59,900 | none |  |
| 19 | 0x1405 v2 | COLLECTION_CREATE | 63,200 | none |  |
| 19 | 0x1411 v2 | CLASS_ADD | 52,500 | none | 1 (fields_known) |
| 19 | 0x1412 v1 | CLASS_CLOSE | 58,600 | none |  |
| 19 | 0x1414 v1 | RECEIPT_REFUSE | 22,500 | none |  |
| 19 | 0x1415 v2 | POWER_CANCEL | 48,800 | none |  |
| 19 | 0x1416 v1 | CONTROL_OFFER | 48,800 | none |  |
| 19 | 0x1417 v1 | CONTROL_ACCEPT | 48,800 | none |  |
| 19 | 0x1420 v1 | ORDER_CANCEL_ALL | 10,300 | none |  |
| 19 | 0x1421 v1 | BATCH_FILL | 10,300 | none |  |
| 19 | 0x1427 v1 | RESALE_LOWER | 56,200 | none |  |
| 19 | 0x1431 v1 | STATE_FIRE | 86,700 | none |  |
| 19 | 0x1432 v1 | MACHINE_SET | 52,300 | none |  |
| 19 | 0x1433 v1 | SCRIPT_SET | 24,700 | none |  |
| 19 | 0x1434 v1 | BLOB_PUT | 49,500 | none |  |
| 19 | 0x1437 v1 | CONSERVE | 16,700 | none |  |
| 19 | 0x1438 v1 | ENDOW_PAY | 21,600 | none |  |
| 19 | 0x1439 v1 | ENDOW_DRAW | 21,200 | none |  |
| 19 | 0x143a v1 | ATTEST | 497,200 | none |  |
| 19 | 0x143b v1 | ATTEST_REVOKE | 15,700 | none |  |
| 19 | 0x143c v1 | ATTEST_ACCEPT | 16,700 | none |  |
| 19 | 0x143d v1 | CATALOGUE_SET | 15,700 | none |  |
| 19 | 0x143e v1 | INDIVIDUATE | 15,700 | none |  |
| 19 | 0x1440 v1 | RIGHT_GRANT | 66,100 | none |  |
| 19 | 0x1440 v2 | RIGHT_GRANT | 66,100 | none |  |
| 19 | 0x1441 v1 | RIGHT_END | 46,300 | none |  |
| 19 | 0x1441 v2 | RIGHT_END | 46,300 | none |  |
| 19 | 0x1442 v1 | LOCK | 68,800 | none |  |
| 19 | 0x1443 v1 | UNLOCK | 46,300 | none |  |
| 19 | 0x1446 v1 | BIND_RELEASE | 68,500 | none |  |
| 19 | 0x144b v1 | RECIPE_RUN | 54,700 | none |  |
| 19 | 0x144c v1 | COMPOSE_DECLARE | 46,300 | none |  |
| 19 | 0x144d v1 | RECIPE_DECLARE | 57,100 | none |  |
| 19 | 0x144e v1 | CITE | 42,600 | none |  |
| 19 | 0x1464 v1 | ATTESTOR_SET_CREATE | 34,700 | none |  |
| 19 | 0x1465 v1 | CUSTODY_ATTEST | 68,500 | none |  |
| 19 | 0x1466 v1 | SEAL_OPEN | 50,000 | none |  |

(`routed` = `tx_exec` sends it to a handler; `handler only` = a vector-tested handler without a route; `none` = no handler, the tx is skipped with a named `unsupported`. The census column is
`replay-data/tx-types-66797-110583.txt`: the Watcher's own `/api/block/<h>/txs` over 43,787 blocks; the last word is the Watcher's status.)

## Not coded (state 2026-12-23)

Between block 54,963 (rule 10) and today (rule 19, tip about 110,590) the executor is verified only through **55,539**: the bodies of 55,540..57,775 and the state to start the Watcher's export
66,797..110,586 from are not in the replay data (`cloud_replay.sh run 55539 N` stops at "canonical blocks 1..=55539 not all found"). Everything below is therefore **modelled but not replayed**.

1. **Per-op handlers** for every op marked `none` above, in the order the chain used them (census): 0x801 PTDH_GRANT (3 blocks), 0x130 HANDLE_RELEASE, 0xa01 FEE_SPONSOR_SET, 0x603 / 0x610 / 0x611 (decision ops with no handler),
   0x1401 / 0x1407 / 0x140c / 0x1410 / 0x1411 (rule 12/14 NFT-order and champion ops, field lists only), 0x112 IDENTITY_EXIT, 0x122 / 0x123 manager ops, 0x114 IDENTITY_MERGE_STEP, 0x802..0x804, the AI provider ops, escrow 0xb01..0xb05,
   sponsorship 0xa02, and the ops opened by rules 15..19.
2. **Handler-only ops without a route** (`tx_exec` gives `unsupported: op 0x..`): 0x108 / 0x109 / 0x10c (v1 forms; the rule-15+ v2/v3 forms are not modelled). Routed in the ops-B pass (below): 0x903, 0x904, 0x905, 0x106, 0x10a, 0x10b; refused as `invalid` because no shipped rule admits them: 0x902, 0x10d, 0x10e.
3. **Envelope shapes** (0.3.40, `docs/TX-ENVELOPE.md`): fee modes 1 / 2, keyType 5, the header / signature-list admission of rules 1..19, co-signing (rule 17) and the failure leaf are modelled and compared with the official
   code; none but the P-256 signature of 54,114 and the two failure leaves is verified on a real block. Still open: eth refs, keyType 4 / 6, member-approval groups, rule-19 network forms, and the per-op "feeMode must be 3" rules of rule 18.
4. **Per-rule behaviour inside ops we do have**: the rule 11..19 definitions' flags (`fail_closed`, `merge_key_once`, `mode2_no_rules`, `ptdh_classes`, ...) are now READ from the official schedule (`rule_defs`, `exec::Rules::def()`, 0.3.40), but the handlers do not consult them yet (the per-op code that branches on them is the other threads'); per-op dynamic work (the `null` rows, the AI channel ops, per-item terms of the rule 15..19 ops) is not modelled.
5. **Block-end / system steps of rules 11..19** (hold queue from rule 17; outbox, bridge, delivery from rule 18; payments, champions, pools from rule 19; the `ethInputRoot` and `outboxRoot` slots): another thread (`src/day_roll.rs`, `rule19/pipeline.rs`).

## Handlers pass (branch claude/handlers-*): identity extras

Re-expressed from official 0.31.18 `chain-tx/src/identity_extras.rs`, `membership.rs`, `control.rs`, `ptdh/mask.rs`, `validator_seat.rs` (cited in `src/exec/extras.rs`). All modelled, none verified: none of these ops is on chain in 37,414..55,539.

Now executable and routed in `tx_exec`: 0x130 HANDLE_RELEASE, 0x112 IDENTITY_EXIT, 0x122/0x123 manager set/revoke, 0x110 (rule>=9 shape, policy read, pTDH/seat/control reads), 0x201, 0x303 (rule 18 deletes the MLS device). HANDLE_CLAIM gained take-back at rule>=10, DELEGATION_SET the rule-10 term rule (997 needs a bound delegate), nonce_skip the nonce floor and the lanesUsed bit. From rule 10 the delegation use cases are the official ones (set 1..17, 997, 998; revoke 1..998).

Stops with a named Gap (state codec not written): PtdhHolder summary, policy naming the leaving wallet, ValidatorSeat, ControlPending, removal of another wallet under the control rule.

(Superseded by the Ops-B pass below.) Not routed, with reason: 0x903/0x905 need fee payer classes 0 and 3 (envelope); 0x904/0x905 model differs from official delivery records; 0x902 same; 0x10d/0x10e fee cap param unknown; 0x106/0x108/0x109/0x10a/0x10b/0x10c need co-signed signature lists (envelope). Findings: the envelope's lanesUsed+1 guess is wrong (official is a bitmask `1<<lane`); `money::pending_claim` meters 6,000 once, official meters per item (and has a different shape at rule 11); HANDLE_COOLDOWN_END consumer in day_roll must also delete HandleTakeBack.

Still without handlers: 0x603/0x610/0x611 (need a Decision record codec), 0xa01/0xa02, 0x801..0x804, 0x114, escrow 0xb01..0xb05, 0x1401/0x1407/0x140c/0x1410/0x1411 and the rule 15..19 pairs.


## Ops-B pass (branch claude/ops-b-*): claims, co-signed lists, fee classes 0 and 3

Re-expressed from official 0.31.18 `chain-exec/src/handlers/{pending,award}.rs`, `delivery.rs`, `fees.rs`, `chain-tx/src/{work,rules}.rs`. Status: **matches the official source (modelled, synthetic tests in `tests/claims_exec.rs`)**. **Verified on real blocks: nothing**: none of these ops is on chain in 37,414..55,539.

- `accepts_op` (official `rules.rs`, dumped in `data/official-op-work.json`): **0x902, 0x10d and 0x10e are accepted by no rule 1..19**, so the official validator refuses them at admission; `keep_cap` and the 0x902 delivery model are unreachable and `tx_exec` returns `invalid` for them. 0x903 is accepted only from rule 11; 0x904 and 0x905 from rule 6; 0x106, 0x10a, 0x10b from rule 9; 0x108, 0x109, 0x10c from rule 10.
- 0x903 PENDING_CLAIM: 10,300 + 6,000 per item below rule 11, 27,300 + 23,200 per item from rule 11; the credit goes to `Balance[ADDRESS a]` from rule 11 (earlier a bound principal is credited when a binding exists). Item check failure 0x2903 is inadmissible (an `invalid` tx, not a leaf).
- 0x904 AWARD_DELIVERY_SET writes `AwardDelivery` (0x0919) for CLAIM and deletes it for AUTO; 0x905 AWARD_CLAIM pays amount less the fee reservation to the address account. Switching to AUTO with a claimable, and an unlisted AUTO refund, need the settle list (`awards::list_account`): a named gap.
- Fee payer classes: PENDING_CLAIM pays from the claimed total (class 0), AWARD_CLAIM from the claimed amount (class 3, reservation taken from the claimable before the handler). `fee_cover::tag_of` is now total: every op outside the 0.29.0 table takes the neutral tag (the official `payer_of` special-cases only IDENTITY_CREATE, PENDING_CLAIM, AWARD_CLAIM, KEEP, LEAVE).
- Co-signed ops (0x106, 0x10a, 0x10b): entry 0 is the principal's key, each role-2 entry is a keyType-1 signature over the txId charged `cosigner` (7,400 RU at rule >= 6); each co-signer gets a `0904` marker if absent.
- Price fix: W1 `new_member` is 3,700 (was modelled as 400) at rule >= 6; `credit` is 11,100.
- AccountPolicy read cost (12 RU per byte) was already in `exec::run` (`policy_term`).
- Still open: v2/v3 proposal forms (rule 15+), 0x108/0x109/0x10c routing, rule-18 per-op "feeMode must be 3", keyType 4 and 6, member-approval groups, rule-19 network forms, eth refs, fee mode 1 second payer. The HANDLE_COOLDOWN_END queue consumer does not exist in this tree (block-end queue items are another thread's area), so the `HandleTakeBack` delete is left with it.

## 9. Update (ops-a): handlers added with differential cases

0xa01, 0xa02, 0x603, 0x610, 0x611 now have step 6, base work (`exec::later`), handler and failure leaves, compared with the official handlers on made-up inputs (docs/OFFICIAL-CASES.md, `tests/official_cases.rs`). **Synthetic match only; not verified on a real block and not routed in `tx_exec`.** Still without handlers: 0x801..0x804, 0x114, escrow 0xb01..0xb05, 0x1401/0x1407/0x140c/0x1410/0x1411 and the rule 15..19 pairs.

## G2 pass: NFT draft ops, MODEL ops, bare 0x609

Made-up inputs (opcase, official crate): 0x1405, 0x1407, 0x1410, 0x1411 (rules 12..18) and 0x1001/0x1002 (rule 12+), 433 new cases, all equal in status, work, growth and rows. Real blocks (teacher-forced): the NFT ops at 8 blocks and 0x1001 at 63536 match write set and RU. Details and the remaining unsupported blocks are in docs/OFFICIAL-CASES.md, section "Ops pass G2".

## H2 pass: first POLICY_SET, control co-signers, principal-bound 0x901, rating spend_grant, held-leaf 0x608

Teacher-forced run 60141..113346 (full range): 53,063 ok / 92 diff / 51 unsupported (before: 53,018 / 139 / 49). Real blocks that went from `unsupported` to matching write set and RU (the official handlers re-expressed from `chain-exec` v0.31.18): 64977 (POLICY_SET without a 0109 record, incl. the `bound_member` read), 73601 (principal-bound 0x901), 83674 / 105980 / 106079 (RATING_SET: MergeWork/MERGING and reduction-job predicate, faithful `spend_grant`), 102874 (control co-signers of 0x105), 104726 / 105027 (0x608 ballot keyed by the poll's snapshot-day leaf cid, through `day_roll::held_leaf_as_read`). No regression among blocks that were ok.
Side effect: 10 blocks that were `diff` (74909, 81699, 81825, 82296, 93312, 94475, 94479, 97278, 102871, 103041) now stop at the named gap "a control change signed by no senior wallet" instead of producing a wrong write set.
Still `unsupported` (not coded): 0x1408 (66739), 0x140c (95033), PTDH 0x801 (90999, 93097, 95907, 111519), 0x113/0x114 stepped merge (110617, 110668, 111302, 111328), 0x609 settle with entries (71549, 113055), queue items 0x0f45 (95090, 103705-7) and 0x0f37 (106572-3), pTDH grant scan with a book (23 blocks). No opcase made-up-input cases were added in this pass. No day is marked verified.
