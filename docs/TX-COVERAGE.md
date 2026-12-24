# TX-COVERAGE: every transaction of the official Transactions page, against what the executor and the Watcher model

Written 2026-12-05 (the day rule 11 starts, slot 61,920). Purpose: when the Watcher turns a day **purple** (the ledger check was skipped, `docs/EXECUTOR.md` 14q), the cause is an op, an envelope shape or a rule the executor does not model. This page lists, for each entry of the validator app's Transactions page, which op code(s) it is, which state families it touches, whether the executor models it, and whether a real on-chain example has ever reproduced it. Section 3 ranks what is most likely to turn blocks purple next.

Sources, all static and read-only: this repo (`src/tx_exec.rs`, `src/exec/*`, `testdata/op-schema.json`, `docs/EXECUTOR.md`, `docs/OPS-RUST.md`, `docs/OPS-GAPS.md`); the spec repo (`spec/OPS-TABLE.md`, `RULE10-SCHEDULE-0.31.1.md`, `EXECUTOR-RULE10.md`, `STATE-FAMILIES.md`); a re-scan of the archived block bodies 39,200..57,973 (distinct block records, fork siblings included; below 39,200 only `0x901` exists); and a static read of the official 0.31.1 `validator` (x86_64 slice, `llvm-nm`, `objdump` over bytes copied out of the file; the binary was never run, nothing was started, nothing was committed). Tags: **[data]** on chain, **[BIN 0.31.1]** read from the binary, **[spec]** from the spec repo, **[INF]** inferred.

## 0. Read this first: the page is newer than the 0.31.1 binary

The Money group of the 0.31.1 binary has exactly one entry (`Send`); its `groups()` function (embedded wallet source) also has the Identity, AI providers, Lent TDH (proxyTDH) and "Shared wallets and signing rules" groups, and the device wallet ("Your 6529 wallet") is a separate set of screens. **Hold a payment, Put up a prize, Act on an escrow, Claim transfers, Pay others' fees and Your sponsorships are not in 0.31.1** (no such strings, no handler symbols, no op names in `chain_tx::schema::Registry::build` 0x1035b83c0). The embedded source says `For the sponsorship day (rule version 11), off until then: FLAGS = { sponsoredFees: false }`, and `chain_tx::versions::definition` stops at row 10 (`docs/EXECUTOR.md` 14zj). So the escrow and sponsorship rows below cannot be mapped to op codes from this binary; they need the newest release (the one that shows these screens). The open request of 14zj stands: run `tools/rule_schedule_scan.py` on that binary and send its `release.json`.

Words used: **purple** = the executor met something it does not model (unsupported op, envelope, Gap) or a mismatch, and skipped the ledger check from there to the next kept snapshot. "Routed" = `tx_exec` sends that op to a handler during block replay; "handler only" = `src/exec` has a handler tested against spec vectors, but `tx_exec` has no route, so the first real tx of that op ends the replay with `unsupported: op 0x... in a principal-bound tx` (or a bare-wallet variant).

Status legend (the four classes asked for):

* **V** modelled and verified against real roots (results root and/or state root of real blocks reproduced).
* **M** modelled but unverified (no on-chain example yet; spec or binary text only; vector tests at most).
* **G** seen on chain, known gap (a part of it is not reproduced or not modelled).
* **N** not modelled and not yet seen.

## 1. Envelope facts that apply to many rows

All 449 archived txs (39,200..57,973) have header `keyType 1`, `feeMode 3`, no `sponsorRef`, no `authRef`; signature lists are one 65-byte signature, except two joins (roles 0 + 4), one merge (roles 0 + 5) and one POLICY_SET v2 (roles 0 + 6, the second a P-256 signature). Every `0x901` is a bare wallet (principal zero). `tx_exec` refuses anything else:

| envelope shape | executor today | on chain |
|---|---|---|
| `feeMode` 1 / 2 with a `sponsorRef` (sponsored fee, rule 11+) | **M, 0.3.40**: admitted by `envelope` (official `check_header`), the sponsor pays (`sponsor_fee`, docs/TX-ENVELOPE.md); mode 1 with an allowance that does not cover failures stops (`unsupported`, second payer) | never |
| header `keyType` 5 (raw P-256) | **M, 0.3.40**: `esig::verify_p256_tx`; the signature itself is verified on the REAL role-6 entry of 54,114 (header 5 not on chain) | never as entry 0; role 6 in 54,114 |
| header `keyType` 3 (contract wallet) and 24 (delegate) | refused `0x0204` by `envelope` at every rule of the shipped schedule (the approvals gate is shut in all 19 entries) | never |
| header `keyType` 4 (epoch), 6 (WebAuthn) | `unsupported` (named gaps) | never |
| session key (`keyType 2`, `authRef`) | modelled, **M** (no real session-key tx has ever appeared) | never |
| co-signed lists (role 2 or more than one signature) | the list is checked by `envelope::check_signature_list` (rules 1..19, compared with the official code); `tx_exec` runs only the three shapes above and mode 2's sponsor entry, anything else `unsupported` | never |
| failed handler (any result code) | leaf with `ru = sigWork + sponsorWork + opWork so far + 50 x envelope bytes`, handler overlay dropped. VERIFIED only for 0x2120 at 49,286 and the stale-rating 0x1001 at 50,692 / 50,696 / 50,700; every other failure is **M** (0.3.40, official `tx.rs`) | 3 blocks |
| ops missing from `testdata/op-schema.json` (0x112, 0x122..0x124, 0x130, 0x140, 0x801..0x804, provider ops 0x1004, 0x1005, 0x1009, escrow ops 0xb01..0xb05) | the tx does not parse: `unsupported: tx that does not parse` | never |

## 2. The table

Counts are `n (first height)` from the re-scan. Op codes of rows marked [BIN 0.31.1] come from the id stores of `Registry::build` (ids 0x101..0xe02 plus 0x1004 / 0x1005); the third provider op, SERVING_GRANT, is op 0x1009 (read from the 0.31.2 binary by the spec catalog, `spec/TX-CATALOG.md` in the validator-binary repo). Rows marked [CAT 0.31.2] take only the op code from that catalog; no wire layout or handler is modelled here.

### MONEY

| Page entry | Op | State families (spec `OPS-TABLE.md`, `STATE-FAMILIES.md`) | On chain | Executor | Status |
|---|---|---|---|---|---|
| Send $fake6529 | 0x901 BALANCE_TRANSFER | 0901 balances (kind 2 address, kind 1 principal), 0003..0005 numbers (new recipient), 0904 proof marker, 0202 nonce, fee market 0a05..0a07, fee pool | 116 (39,596) | `money::transfer`; routed for a **bare wallet** to an address or principal recipient. Every RU class (145,300 / 152,600 / 167,950 / 175,250) and the results roots reproduce; 55,058..57,775 all match | **V** for bare-wallet sends. A send **from an identity (principal-bound)**, a non-native asset, a failing send (balance, self, missing principal) and a sponsored-fee send are `unsupported` (**N**) |
| Hold a payment (escrow for set payees) | 0x0b01 ESCROW_CREATE, template 1 [CAT 0.31.2, code only] | unknown | never | none | **N** |
| Put up a prize (escrow pays a decision's winners by place) | 0x0b01 ESCROW_CREATE, template 2 (same code as Hold a payment) [CAT 0.31.2, code only] | unknown ([INF] a prize that pays a decision's winners probably touches the 0.29.0 `0x609 SETTLEMENT_REQUEST` / `0x60a VOTE_RELEASE` machinery, which is modelled only to a named Gap) | never | none | **N** |
| Act on an escrow (add, pay out, send back, cancel; by ID) | 0x0b02..0x0b05 [CAT 0.31.2, codes only] | unknown | never | none | **N** |
| Claim transfers (sent before the wallet used the chain) | 0x903 PENDING_CLAIM (pendingIds) [spec] | 0905 pending, 0906 pending count, 0901 escrow kind 0xf, 0003..0005, 0102, 0904 | never (0 `0905` rows; parking needs `minPendingAmount`) | `money::pending_claim`, handler only (not routed); destination and 0906 sides are MODEL | **M** |
| Pay others' fees (fee sponsorship, rule 11) | 0xa01 FEE_SPONSOR_SET. **The 0.31.1 field list that used to stand here is stale: the layout changed in 0.31.2** (beneficiaries as (kind, value), ops, per-action, per-beneficiary, total and daily caps, flags and expiry; see spec `TX-CATALOG.md` 4.6; `testdata/op-schema.json` is not re-verified against it). 0xa02 revoke carries only allowanceId. [CAT 0.31.2] | not decoded (0130 FeeSpend is the old fee-spend meter, not this); allowance rows, pledge settlement at the cycle roll | never | wire in `op-schema.json` and `ops.rs`; no handler (the 0.31.1 binary has none either); `feeMode` 1 / 2 refused | **N** |
| Your sponsorships (what each has left, end one) | 0xa02 FEE_SPONSOR_REVOKE (allowanceId only) [CAT 0.31.2] | as above | never | as above | **N** |

### IDENTITY

| Page entry | Op | State families | On chain | Executor | Status |
|---|---|---|---|---|---|
| Claim or change a handle | 0x103 HANDLE_CLAIM (also the handle inside 0x101) | 0101, 0105 handle, old-handle parking queue 1101 | 9 (46,946); 12 `0x101` (45,960) | `h1xx::handle_claim`, `identity_create`; routed; rules 7 and 8 reproduce; rule-8 +3,700 read and `boundCycle` fitted from 50,449 | **V**; one open RU gap: 52,582 (rule 9, model minus header -1,450, not re-checked) |
| Add a wallet (two wallets sign) | 0x10f IDENTITY_JOIN (roles 0 + 4) | 0101, 0102, 0103, 010a, 0114, 0117, 0001 | 2 (49,339; 54,447) | `h1xx::join`; routed for the two-signature shape | **V** at rule 8 (49,339 exact); rule 9 (54,447) needs `JOIN_RULE9_EXTRA_RU = 8,200`, fitted to that one tx **[INF]**, state root after it matches |
| Leave the identity | 0x110 IDENTITY_REMOVE (rule 6, the wallet signs) and, with identity extras (rule 10), 0x112 IDENTITY_EXIT (`from`) [BIN 0.31.1] | 0101..0103, 010a, 0114, 0117 (+ roster effects) | never | 0x110: handler only, vector-tested (not routed). 0x112: not in the op schema | 0x110 **M**; 0x112 **N** |
| Add a delegation | 0x120 DELEGATION_SET | 0120, 0121, 0122, 0904, 0202 | 4 (47,968; last 54,421) | `h1xx::delegation_set`; routed, bare and bound | **V** (47,968 / 47,987 / 48,011 exact; 54,421 at rule 9 passed the tx-results check, its own state root was not checked because the store had diverged at 54,114) |
| Revoke a delegation | 0x121 DELEGATION_REVOKE | 0102, 0120..0122 | 2 (49,286; 49,371) | `h1xx::delegation_revoke`; routed | **V** (49,286 is the first failure leaf on chain, 0x2120) |
| Give REP or NIC | 0x701 RATING_SET (matter 1 REP, 2 NIC; target kind 1 identity, 2 wave) | 0701..0709, 0001, 0003..0005, 0113 (read), 0301, 0d03 | 102 (44,988) | `money::rating_set`; routed; identity and wave targets (48,305), removal (50,604, 56,248), unchanged value (51,171), stale-version leaf (50,692..50,700), rule-10 +2,400 | **V**. Not modelled: the grant-paid path of rule 10 (`ptdh::own::check5`, `spend_grant`), see Lent TDH |
| Add or change a detail | 0x131 PROFILE_STATEMENT_SET (slot, expectedVersion, type, contentHash) | 0106 (66-byte key, 43-byte value), 0904, 0202 | 4 (57,137) | `exec/statements.rs`, read from the 0.31.1 handler (0x103361ea0); RU 139,650 reproduced; 55,058..57,775 all match | **V** |
| Remove a detail | 0x132 PROFILE_STATEMENT_REMOVE | 0106 (delete) | never | same file, read from 0x1033622b0 | **M** |
| Merge two identities | 0x113 IDENTITY_MERGE (from, keepHandle, maxUnits; roles 0 + 5) | 0113 MergeWork (keyed by `into`), 0101, 0102, 0103, 010a, 0117, 0003..0005 (BOUND_ADDRESS number), 0901 (reserve kind 5, payer kind 2), 0904 (consent wallet), later 011b / 011c | 1 (54,963) | `h1xx::identity_merge` writes what the official handler writes AT INCLUSION (0.3.24, docs/EXECUTOR.md 15o): reserve, q MERGING, MergeWork[p], 48 units; the rest runs in `day_roll::merge_step_run` after the rating scan's hook (`meet`) gives the merge a place. Base work 172,000 is a fit [INF] (~52-67k RU of the official start are unexplained). `EXEC_MERGE_INCLUDE=0` restores the 0.3.23 net-effect model | **G** (seen once; other shapes, several wallets, keepHandle 1, grants / leftover / policy / handle on either side, the merge result codes are not modelled and stop with a named Gap; ratings of either side ARE walked since 0.3.27, docs/EXECUTOR.md 15q, `src/merge_ratings.rs`) |
| Finish a merge | 0x114 IDENTITY_MERGE_STEP (into, maxUnits) | 0113 | never | in the op schema; `unsupported: gap in IDENTITY_MERGE_STEP` (`merges::step` 0x1033c73d0 not read) | **N** |
| Release the handle (30-day reclaim) | 0x130 HANDLE_RELEASE (expectedCurrent) [BIN 0.31.1] | 0105 handle, 0101, cooldown record (family not decoded) | never | not in the op schema (`identity_extras::release` 0x1034364c0 not read) | **N** |
| Appoint a delegation manager | 0x120 DELEGATION_SET with the MANAGER use case | 0120..0122 | never | the plain 0x120 is **V**; the manager-only rules (`identity_extras::delegation_set_rules`, `check_manager`) are not modelled | **M** |
| Set a delegation as a manager | 0x122 DELEGATION_MANAGER_SET [BIN 0.31.1], signed by the manager wallet | 0120..0122 [INF] | never | not in the op schema (`manager_set` 0x103434500) | **N** |
| Remove a delegation as a manager | 0x123 DELEGATION_MANAGER_REVOKE [BIN 0.31.1] | 0120..0122 [INF] | never | not in the op schema (`manager_revoke` 0x1034350b0) | **N** |
| Refuse a delegation | 0x124 DELEGATION_RENOUNCE [BIN 0.31.1] | 0120..0122 [INF] | never | not in the op schema (`renounce` 0x1034369d0) | **N** |

### AI PROVIDERS (rule 10, `ai::open`)

| Page entry | Op | State families | On chain | Executor | Status |
|---|---|---|---|---|---|
| Become an AI provider | 0x1004 PROVIDER_REGISTER (listing fields, contact bytes[]) [BIN 0.31.1] | not decoded | never | none (`ai::register` 0x1034be7c0) | **N** |
| Change your provider listing | 0x1005 PROVIDER_UPDATE (expectedVersion, listing, pause 0 keep / 1 pause / 2 resume [INF values], contact) | not decoded | never | none (`ai::update` 0x1034be1c0) | **N** |
| Publish serving keys | 0x1009 SERVING_GRANT, "own" form (`ServingGrantOwn`, postBeforeSeconds) | not decoded | never | none (`ai::grant` 0x1034bc670) | **N** |
| Post a signed key list | 0x1009 SERVING_GRANT, "post" form (`ServingGrantPost`: anchorEpoch, anchorMix, signature) | not decoded | never | none | **N** |

### LENT TDH (proxyTDH, rule 10, `ptdh::open`)

Live since 4 Dec 00:00 UTC (rule 10, block 54,903). No op 0x801..0x804 has appeared up to 57,973 [data]. Op codes 0x801..0x804 are in `Registry::build` [BIN 0.31.1] and match the earlier 0.29.0 reading [spec V46 / V79]. The families are the 0810..081e group (`ptdh_grant`, `ptdh_scope`, `ptdh_holder`, `ptdh_reduce`, `ptdh_scan`, `ptdh_list`, `ptdh_by_grantee`, `ptdh_in`, `ptdh_out`, `ptdh_grant_at`, `lent_cut`, ...) [spec]; only 081b has rows so far.

| Page entry | Op | On chain | Executor | Status |
|---|---|---|---|---|
| Lend TDH | 0x801 PTDH_GRANT (grantees, amounts, endDay, scope; `maxGranteesPerTx` 20) (`ptdh::grant` 0x10349c830) | never | not in the op schema; the rule-10 params are set | **N** |
| Take back lent TDH (lender revoke, or the borrower gives back) | 0x802 PTDH_REVOKE (`ptdh::revoke` 0x1034a0250) | never | none | **N** |
| Change when lent TDH ends | 0x803 PTDH_END_SET (`ptdh::end_set` 0x1034a0790) | never | none | **N** |
| Rate with lent TDH | 0x804 PTDH_RATE (a rating in the lender's name) | never | none; a vote-scan credit read is wired as **[INF]** (14ze) | **N** |

### SHARED WALLETS AND SIGNING RULES (rule 9 / 10)

| Page entry | Op | State families | On chain | Executor | Status |
|---|---|---|---|---|---|
| Sign a request (paste a code) | no op of its own: a co-signature (role 2) on the request's op | n/a | never | any multi-signature list other than the three seen shapes is `unsupported` | **N** |
| Shared wallets (send from one, add to it, change its rules) | 0x901 from / to the shared principal; 0x108 PROPOSAL_CREATE (account, expiresAt, opType, action = transfer body), 0x109 PROPOSAL_APPROVE, 0x10c PROPOSAL_EXECUTE, 0x10b POLICY_CANCEL; rule changes by 0x105 | 0109, 010b..010f, 0704, 0708, 0901, 0904..0906; send from a shared principal is a principal-bound 0x901 | never | proposal handlers are handler only (vector-tested, **model-only** for `execute`: repReads, hold nodes, rating-scan approver walk are Gaps); a principal-bound transfer is `unsupported` | **M** (handlers) / **N** (replay) |
| Create a shared wallet | 0x10a SHARED_CREATE (policy body) | 0003..0005, 0101, 0102, 0109, 0904, 0918, 0c12, 0c15, 0c21 | never | `policy::shared_create`, handler only, **model-only** (numbers scope word, `binding_moved` hook) | **M** |
| Signing rules (how many identity wallets must sign) | 0x105 POLICY_SET v1 / v2 on the identity principal; 0x106 RECOVERY_START | 0109 (v2 row 244 bytes), 0102, 0904 | one bare v2 (54,114), none principal-bound | 0x105 v1 principal-bound is routed (**M**: no 0109 record is a Gap); v2 only for the bare shape of 54,114; principal-bound v2 and RECOVERY_START v1 / v2 are `unsupported` | **G** |

### YOUR 6529 WALLET (device wallet: passkey, daily limit, recovery code; rule 9)

The wallet screens use these ops [BIN 0.31.1, wallet source `OP` table]: IDENTITY_CREATE, HANDLE_CLAIM, POLICY_SET (v2), RECOVERY_START (v2), POLICY_CANCEL, WALLET_LOCK, CAPABILITY_REVOKE, BALANCE_TRANSFER, PENDING_CLAIM. "Held" payments are a node-side hold (`POST .../hold`, lane 3), not a chain op. Signer entries are P-256 (key type 5). The only wallet-module tx on chain is 54,114, which is a sign-up shaped bare POLICY_SET v2 (two members, dailyLimit 1e20, recoveryDelayDays 7, soloStop 0; role-6 P-256 signature) [data].

| Page entry | Op | State families | On chain | Executor | Status |
|---|---|---|---|---|---|
| Pay (daily limit) | 0x901 by a wallet that has a 0109 policy (device signs; over the limit goes through a held payment / proposal) | 0901, 0109 policy read, 0904 | 0 device-wallet payments | transfer routed only for a plain secp256k1 bare wallet; the daily-limit term, a P-256 signer and held payments are not modelled | **N** |
| Lock (and unlock) | 0x140 WALLET_LOCK (action 1 lock / 2 unlock; lane 9) [BIN 0.31.1] | lock record (`wallet_rules::LockRecord`, family not decoded) | never | not in the op schema | **N** |
| Daily limit | 0x105 POLICY_SET v2 (dailyLimit u128; raising it is a waiting change) | 0109 | 1 (54,114, creation only) | `policy::policy_set_v2_bare`, the one bare shape; RU 294,100 reproduced; **the state root at 54,114 does not reproduce** (cause unknown; 14za item 4, 14zm item 7) | **G** |
| Recovery contacts | 0x105 POLICY_SET v2 (members, recovery-class nodes) and 0x106 RECOVERY_START v2 (+ starters u16) | 0109, 0904 | creation only, as above | RECOVERY_START v2 is a named Gap; field order of the v2 start body is [INF] | **G** |
| Devices (add, replace, recover a computer; stop a waiting change) | 0x105 v2 with the new signer's role-6 P-256 entry; 0x106 v2 for a lost computer; 0x10b POLICY_CANCEL to stop a waiting change | 0109, 010b, 0904 | creation only | 0x10b handler only (kind 1 vector-tested); the rest as above | **G** |

### Seen on chain but not on the Transactions page

| Op | What | On chain | Executor | Status |
|---|---|---|---|---|
| 0x301 CAPABILITY_GRANT | key grants (session keys, budgets) | 42 (45,006) | `grant::grant`, routed | **V** for key grants; an account grant is refused with status 0xb as in the spec; the session key's own txs (key type 2) have never appeared (**M**) |
| 0x604 / 0x605 / 0x606 | submission create, withdraw, vote | 36 (47,059) / 25 (51,260) / 75 (46,522) | `submission`, `decisions`, `vote`, routed | **V** (rules 7..10, including the first `vote::approve` at 56,401) |
| 0x102 PROFILE_REPLACE | edit identity | 18 (45,091) | `h1xx::profile_replace`, routed | **V** |
| 0x401..0x404, 0x501..0x504, 0x607..0x60a | groups, waves, moderation, polls, settlement | never | routed (`exec/groups.rs`, `waves.rs`, `polls.rs`, `decisions.rs`) | **M**; 0x609 / 0x60a stop at a named Gap |
| 0x601 / 0x602 / 0x603 / 0x610 / 0x611 | pauses, decision open / create / archive | never | op schema only, no handler | **N** |

## 3. Prioritized purple stops

Ordered by how soon and how surely each should turn blocks purple, with the first thing that would fail. Frequencies are from the 449 archived txs (0x606 75, 0x901 116, 0x701 102, 0x301 42, 0x604 36, 0x605 25, 0x102 18; everything else under 15).

**Already certain**

1. **Rule 11 itself (slot 61,920, header 57,776 and on).** The rule-11 schedule entry, per-op work table and any new day-roll code are in no archived file, and the 0.31.1 binary refuses rule 11 (`schedule::rule_entry` only builds `1 < v < 11`). Rule 11 is modelled as rule 10 and the entry is searched against the header state root (14zj). If no candidate matches, every rule-11 block is `unsupported` (purple) with the public commitment words in the reason. The 198 archived rule-11 blocks (57,776..57,973) hold no tx, so they test only the roll.

**Newly enabled at rule 11 (sponsorship day) and in the release that has the new screens**

2. **Any sponsored-fee tx (`feeMode` 1 / 2 + `sponsorRef`).** Hits `tx_exec.rs` 382 / 887 whatever the op, so one sponsored transfer, vote or rating turns its block purple. Also `Fee: free for you, paid by <sponsor>` and the welcome gift (`LATER` in the wallet source). Needs: the fee-payer resolution (a sponsor's allowance instead of the signer's balance; `fee_cover.rs` knows only the self-pay classes), the allowance debit rules (perAction / perPrincipal / perPrincipalPerCycle / perPrincipalFail caps).
3. **0xa01 FEE_SPONSOR_SET, 0xa02 FEE_SPONSOR_REVOKE.** In the op schema with a wire layout (the 0xa01 layout changed in 0.31.2, so the schema's copy of it may be stale), no handler. Needs the new release's handlers, the allowance state families, the RU, the `pledgePerCycle` settlement at the cycle roll (a roll-level purple, not only a tx-level one).
4. **Escrows (Hold a payment, Put up a prize, Act on an escrow).** Op codes are 0x0b01 (hold a payment and put up a prize, two templates) and 0x0b02..0x0b05 (act); wire, families and RU unknown. Until they are read from the new binary, an escrow tx fails as `unsupported: tx that does not parse` (unknown op) and a prize settlement will also touch the decision machinery of 0x609 / 0x60a (named Gap).

**Wallet module (live since rule 9, low volume so far: one tx in three days)**

5. **0x140 WALLET_LOCK** (not in the op schema), **RECOVERY_START v2**, **principal-bound POLICY_SET v2**, **P-256 header keys**, and the **daily-limit term of a device wallet's 0x901**. Each is a hard stop on first sight. 54,114 itself still has an unexplained state-root mismatch, so the wallet module is the least verified part (RU fitted, state not).
6. **PENDING_CLAIM (Claim transfers)** only if a transfer was parked (needs `minPendingAmount`, 0 parked rows have ever existed); handler exists but is not routed.

**Likely soon from existing screens**

7. **Principal-bound 0x901 (Send from an identity or a shared wallet).** `unsupported: BALANCE_TRANSFER of a principal-bound tx`. The headline Money op; every archived send is a bare wallet, so this has never been tested.
8. **0x114 Finish a merge, and other 0x113 shapes** (several wallets, `keepHandle` 1, over-cap, REP/NIC reduction running, lent TDH in use). One merge on chain finished inside its own tx; a bigger identity cannot.
9. **Identity extras (rule 10): 0x112 IDENTITY_EXIT, 0x122..0x124 manager and refuse, 0x130 HANDLE_RELEASE.** Not in the op schema, so they do not even parse. Release then reclaim also exercises the handle cooldown.
10. **Lent TDH 0x801..0x804** and the lender-side credit inside 0x701 / 0x606 of a borrower. Open since 4 Dec ("loans for votes may not open until the waves' move to the network is complete"), so volume may come late; the first grant also writes the 0810..081e families no one has decoded from data.
11. **Handler-only ops (cheap to route once seen):** 0x110, 0x10e / 0x10d, 0x106 v1, 0x108 / 0x109 / 0x10c / 0x10b, 0x10a, 0x201, 0x303, 0x902..0x905. The handlers are written and vector-tested; `tx_exec` has no route, so the first real tx ends the replay with `unsupported: op 0x... `.
12. **AI provider ops** (0x1004, 0x1005, SERVING_GRANT 0x1009) and **multi-signature requests** (role-2 co-signatures; Sign a request): parse or signature-list stops. Provider ops are state-heavy and unlikely to matter for balances, but they still turn a block purple.
13. **Any failing tx** other than the two verified failure leaves (0x2120, stale rating 0x1001) is `unsupported`, so the first insufficient-balance send, expired window or over-cap failure turns its block purple whatever the op.

## 4. What closes the most rows

* The newest release's `validator` (and its `release.json`): gives the rule-11 entry, the sponsor and escrow handlers with op ids, families and work, and any new roll code (rows 1 to 4). Static scan only; `tools/rule_schedule_scan.py <path>`.
* A first on-chain example, with its pre-state snapshot, for each **M** and **N** row; the existing method (RU fit from the header, results root, then the commit write set) works as for 0x131.
* Read the 0.31.1 handlers whose addresses are listed above (`merges::merge` / `step`, `identity_extras::*`, `ptdh::*`, `ai::*`, `wallet_rules::LockRecord::apply` 0x1035a3920) to move 0x113 / 0x114, 0x112, 0x122..0x124, 0x130, 0x801..0x804 and 0x140 from **N** (or **G**) to **M**; the op-schema entries for the missing ids come from `Registry::build`.
* Resolve 54,114 (the wallet module's only real example) and 52,068 (14za item 4, 14zm item 7).

## 5. How this was made

* Op census: `spec/tools/op_wire.decode_tx` over `bodies-39200-52379`, `bodies-52380-55539`, `bodies-55540-56499`, `bodies-56500-57499`, `bodies-57500-57973` (spec `main` and `data/chain-exports`), unique by block root. Result, `0xNNN: count (first..last)`: 0x101 12 (45,960..56,194), 0x102 18 (45,091..57,124), 0x103 9 (46,946..52,582), 0x105 v2 1 (54,114), 0x10f 2 (49,339; 54,447), 0x113 1 (54,963), 0x120 4 (47,968..54,421), 0x121 2 (49,286; 49,371), 0x131 4 (57,137..57,635), 0x301 42 (45,006..57,629), 0x604 36 (47,059..57,021), 0x605 25 (51,260..56,944), 0x606 75 (46,522..56,912), 0x701 102 (44,988..57,450), 0x901 116 (39,596..57,651). Nothing else, nothing undecodable.
* Executor status: reading `src/tx_exec.rs` (the routed list is the `matches!` at the transaction loop, plus the bare-transfer branch), `src/exec/run.rs` (handlers), `testdata/op-schema.json` (ops that parse), `docs/EXECUTOR.md` (which blocks matched; 14zi / 14zj: all 2,718 blocks 55,058..57,775 match), `docs/OPS-RUST.md` and `docs/OPS-GAPS.md` (handler status).
* Binary: the Transactions page source (`groups()`, `extrasEntries`, `tdhGroup`, `rulesGroup`) from the embedded wallet JavaScript; op ids from the id stores in `Registry::build` (x86_64 0x1035b83c0..0x1035c8790); handler addresses from `llvm-nm`. No function was executed.
* Redacted: no transaction ids, principals, wallets, handles, IPs or onion addresses appear; only block heights, op codes and public function addresses.

## 6. Rule 19 registry (0.3.4)

`data/rule19-ops-registry.json` holds the 213 (code, version) pairs on 199 codes of the public validator 0.31.18 (names, first rule, group; spec TX-CATALOG 13.2), loaded by `tx_types::registry()`. They are **known ops whose per-op work is not modelled yet**: a transaction of such a pair is skipped and counted under `light.compat.work_unknown_txs`; a pair outside the list (a known code with another version, e.g. 0x108 v1 from rule 15) counts only as unknown. `/api/block/<h>/txs` names them from the registry (for example "POOL_SWAP (0x1504, not modelled yet)"). None of this raises a status in section 2.

## 7. Rule 19 op bodies (0.3.6): field lists known, not verified

`data/rule19-op-bodies.json` (spec V107, from the public validator 0.31.18, commit bd0c606) gives, for the 213 pairs of the registry, the ordered body fields with caps, the EIP-712 type string and type hash, the signer flags (`walletKeyOnly`, `principalZeroAllowed`, `principalZeroOnly`, `inGrantList`) and, for 80 of the 127 pairs opened by rules 15..19, the base work in RU. `src/rule19/ops.rs` loads it. The type hash of every type string (227 documented, plus 3 code-derived ones for the channel ops) equals keccak256 of its string: all match, none forced (unit test `every_type_hash_of_the_data_matches_keccak_of_its_type_string`). The 127 pairs of rules 15..19 carry 142 type strings (the proposal ops 0x108 v2 and 0x109 v3 have one per action).

An op code with a field list and no row in section 2 shows on the block page and in `/api/txtypes` as **"Field list known, not verified"** (status key `fields_known`) with its field names. This is its own status: it is neither "understood" nor "not understood yet", and nothing is claimed about what the op does to the ledger. Section 2 and the `Status` counts are unchanged; no executor path of rule 11 or earlier changed, and rules above 11 stay "partly checked" (nothing here is called by `execute`, so no `state_root_mismatch` can come from it). `decode_tolerant` reads a body against a field list and returns the fields it could read, where and why it stopped, and the trailing byte count; the wire layout it assumes is the one of `opschema`, verified only for the older ops.

Open items, recorded here rather than guessed:

* **0x10f +8,200 term**: the extra fee term of the join at the newest rules (fitted to one example, section 2) has no source in the new data; not modelled.
* **Per-op result codes**: the data lists the handler's result codes by name for most ops, but which one a given input produces, and the failure leaf, is not modelled for any rule 15..19 op.
* **Handlers with no source in the data**: 0x0142, 0x0702, 0x0512, and 0x0d09 .. 0x0d0c (PAYMENT_HOLD, MIXED_REQUEST, KEY_EPOCH_PROPOSAL, DECISION_EXPORT, DELIVERY_JOB_FUND, DELIVERY_FEE_CLAIM, DELIVERY_JOB_SETTLE): the data has their field lists but no handler entry, so no result codes; their field lists are all we know.
* **Base work for 47 pairs** of the 127 (`baseWork` absent): their cost is unknown, so a block holding one cannot be priced.
* **0x1009 SERVING_GRANT v1**: the data has no type string and no body, so no type hash and no field list; it stays "not modelled yet".
* **Channel ops 0x1010, 0x1012, 0x1013**: the docs and the code disagree (the docs list more fields: voucher keys, `claim` items with `close`, `voucherKeyIndex`). The data carries both strings; both hash correctly to their own value. We use `derivedEncodeType` (the code's string) and its field list, and keep the documented string and hash beside it. Which one the chain signs is not confirmed by any block.
* Wire layout of the new ops (counts, optionals) is assumed from `opschema`; no rule 15..19 transaction exists in our chain data (it ends at rule 13).

## 8. Update 2026-12-23 (0.3.38): per-rule work and rules 12..19

`docs/TX-WORK.md` holds the official opWork of every (op, version) per rule 1..19 (dumped from the public validator 0.31.18, compared with `exec::base_op_work` by `tests/official_work.rs`), the per-rule list of ops opened or repriced with the executor's status for each,
and the list of what is still uncoded between block 54,963 and today. Changes to this page's table: 0x124 DELEGATION_RENOUNCE is now **M** (handler, check, route; base work 36,000); the executor takes header rules 12..19 (no more `unsupported: header rule N`),
so a block of those rules is executed up to its first op or step without a handler.
