# The rule-6 IdentityImport, from the public state log (family level)

Source: Mac export run 5 (`6529-validator-binary`, branch `data/chain-exports`, commit b16c0eb), file
`spec/data/state-full/state-log-commits-42595-43859.jsonl.gz`: 1,265 consecutive commits 42595..=43859, one log line per commit
(`seq`, `tag`, `ops` = `[key, put|del, value]`). Commit `seq` equals the block height. Everything here is read from key prefixes (the
first two bytes of a key are its family tag), op counts and value lengths. No key or value content, address, handle or identity is
reproduced (this document stays at family level; the code in `src/predict_import.rs` reads the file locally and prints only counts). The write set is modelled
in "The import model" at the end. A test over the same file is `tests/identity_import.rs` (runs with `MEME_DATA`, skips without the file).

## Summary

* Rule 6 starts at block 43511 (slot 47521). From that commit the engine itself imports a captured identity state: 194,353 rows,
  walked by a cursor in `0115`, finished in commit **43647** (137 import commits, 43511..=43647).
* **No block carries an identity transaction.** Blocks 43511..43875 hold only section 1, votes, kind-2 attests, two kind-2 key
  grants (block 43586) and no tx at all. The import is a state transition driven by block height, not by a block item.
* Ops: 647,553 in commits 43511..=43859. 624,369 of them are in the 137 import commits (602,094 of those in import families, 22,275
  ordinary per-block ops that ride along); the 212 ordinary commits 43648..=43859 hold 23,184 ops (17..338 per commit, mean 109).
* Commits 43648..=43859 are ordinary: no identity family, no family that did not occur before rule 6 (section "Ordinary commits").

## The cursor `0115` and the two per-commit records

Every import commit (and only those) puts three records:

| family | name | per commit | value |
|---|---|---|---|
| `0115` | IdentityImport | one put, key empty | 68 bytes: tag `0001`, file hash (32, constant), `total` u64 = **194,353** (constant), `done` u64, `startMs` u64 (constant), `doneHeight` u64 (0 until the last commit, then **43647**) |
| `0117` | MembershipLog | one put, key empty | 48 bytes (hash and counters, changes every commit) |
| `0119` | IdentitySwitch | once, at 43511 | 52 bytes (carries the two TDH days around the switch, 20786 and 20787) |

`done` rises by 7 per commit at 43511..43516, by about 760 at 43517..43560 (684..768; a few small deltas at 43555..43559), then by
exactly 2,000 per commit from 43561 to 43646, and by 956 at 43647, where `done` reaches `total` and `doneHeight` is set. So the
import is a per-block work budget: up to 2,000 rows per block, identities cost more (about 760 per block, each writes several
records), later row kinds are cheap and take the full 2,000.

## Write families, in the order the import visits them

Counts are ops over commits 43511..=43647 (all puts unless a `del` is named). "Commits" = first..last commit that carries the family.

| order | family | name | ops | commits | key bytes | value bytes | notes |
|---|---|---|---|---|---|---|---|
| 1 | `0101` | Principal | 21,732 | 43511..43561 | 34 | 60..75 (handle length varies) | one per imported identity |
| 1 | `0102` | AddressBinding | 22,680 | 43511..43561 | 22 | 74 | address to principal; 948 more than principals (consolidated wallets) |
| 1 | `0103` | PrincipalAddress | 22,680 | 43511..43561 | 54 | 4 | same count and commits as `0102` |
| 1 | `010a` | BoundAt | 22,680 | 43511..43561 | 35 | 24 | same count and commits as `0102` |
| 1 | `0108` | LegacyId | 21,725 | 43512..43561 | 19 | 37 | 7 fewer than principals |
| 1 | `0104` | Profile | 5,707 | 43512..43561 | 34 | 56 | |
| 1 | `0105` | Handle | 6,067 | 43512..43561 | 9..21 | 53 | key is the handle string; 360 more than profiles |
| 2 | `0120` / `0121` / `0122` | Delegation, ByDelegate, ByCollection | 1,589 each | 43561..43562 (1,295 + 294) | 110 | 53 / 4 / 4 | always written as a triple |
| 3 | `0705` | Category | 6,043 | 43562..43565 | 34 | 18..116 (a name) | numbering kind 4 |
| 4 | `0701` / `0702` / `0706` | Rating, RatingByTarget, RatingAt | 89,355 each | 43565..43609 | 100 / 100 / 39 | 25 / 4 / 69 | always written as a triple |
| 5 | `0703` / `0707` | RaterBudget, RaterAt | 1,471 each | 43609..43610 | 35 / 7 | 20 / 36 | always a pair |
| 6 | `0704` | RatingTotal | 73,792 | 43610..43647 | 68 | 28 | |
| 7 | `0708` | RatingScan | 1 | 43647 | 2 (empty key) | 25 | written in the finishing commit |
| all | `0003` / `0004` / `0005` | NumberCounter, NumberToId, IdToNumber | 22,008 (51 del) / 50,465 / 50,465 | `0003`: all 137; `0004`/`0005`: 43511..43565 | 35 / 43 / 67 | 12 / 44 / 20 | see below |

Step 1 (identities) is the heavy phase, about 760 principals per commit. Steps 2 to 6 run at exactly 2,000 rows per commit, and a
step can share a commit with its neighbour (43561: 335 principals plus 1,295 delegations; 43565: 337 categories plus 1,663 ratings;
43609: 1,692 ratings plus 308 raters; 43610: 1,163 raters plus 837 totals).

The row total of this table is 193,982 of the 194,353; the other 371 units are 370 reserved handles (`0105` status 2, in 43561 between the last identities and the delegations) and the final scan unit (`0708`), see "The import model".

### Numbering families `0003` / `0004` / `0005`

Every imported object that is numbered writes a `0004` (number to id) and a `0005` (id to number) pair, and the counter `0003`
for its kind. The kind is the fifth key byte:

| kind | what it numbers | `0004`/`0005` pairs | counter |
|---|---|---|---|
| `01` | principals, one global scope | 21,732 | one put per commit (137) |
| `05` | the address index inside each principal (one scope per principal) | 22,680 | one counter per principal (21,732) |
| `04` | categories, one global scope | 6,043 | deleted and re-put (51 deletes, 86 puts) |
| `03` | 10 account ids of non-principal wallets, numbered in commits 43556..43557 | 10 | 2 puts |

The `0003` kind-`04` delete is the only `del` of the import families.

## Ordinary families that ride along in import commits

The ordinary per-block work continues inside every import commit (22,275 ops, 3.4% of the import ops): randao and vote bookkeeping
(`0c10`, `0c11`, `0c18`, `0c19`, `0c1a`), fee market (`0a05`, `0a06`, `0a07`), validator weights per vote (`0c12`, `0c15`), the day
award (`0911`, `0912`), the TDH attest round clean (`0d05`, `0d06`, `0d07`, `0d0b` deletes and `0d0c`, 43511..43552) and, at 43544..43557,
the settlement walk and prune of day 20786 with delete forms the 0.27.1 log never had (`0901` 913 dels, `0912`/`0913` 308 dels each,
`0923`/`0924` 313 dels each at 43544, `0922`, `0916`, `0917`, `0920` (332 puts) at 43544..43546, `0902` assets 14 puts, `091f` at 43557,
`0911` del at 43557). The TDH apply of day 20787 is at 43543 (`0001` := 20787, `0d03`, `0d09`, `0d05`/`0d06` puts). The two kind-2
grants of block 43586 write `0c13` (3), `0c14` (2), `0c21` (2), `0c24` (2). `010d` BindingScan is written once (43544).

## Ordinary commits 43648..=43859

212 commits, 17..338 ops each (mean 109, total 23,184). Families (all seen before rule 6 in 42595..43510):
`0911` AwardDay (212 commits), `0912` KeyDay, `0a05`/`0a06`/`0a07` fee market and shares, `0c10`/`0c11` randao, `0c12`/`0c15`
weights (185), `0c18`/`0c19`/`0c1a` checkpoint, participation, finality, and in single commits: the settlement of a day
(`0910` at 43727, `0913`, `0914`, `0915`, `0916`, `0917`), attest marks (`0922`/`0923`/`0924` in 8 commits, `0d07`/`0d0a`/`0d0b` in 9)
and two `0901` Balance puts at 43772 (not a transfer: there is no tx and no `0202` nonce).
Not present after 43647: any identity family, `0202`, `0904`, `0c13`, `0c14`, `0c16`, `0c17`, `0c21`..`0c24`, and none of the
rule-6-only delete forms.

## The import model (`src/predict_import.rs`, tests `tests/predict_import.rs`, `tests/execute.rs`)

The file of the import (194,353 units, hash in rule param 0x061b) is not in any archive. `predict_import` derives the write set of every call from the unit **content**, which is read from the state log above as an oracle input, and compares it with the
real commits. Result over the 137 calls 43511..=43647 (all 24 import families, kinds 1, 4 and 5 of `0003`/`0004`/`0005`): **0 differing records**, 0 missing, 0 extra; the principal id derived for all 21,732 identities equals the log's; the oracle holds exactly 194,353 units.
The 194,353 split as 21,732 identities + 370 reserved handles + 1,589 delegations + 6,043 categories + 89,355 ratings + 1,471 raters + 73,792 totals + the final scan unit (this closes the 371 rows the first reading could not place: 370 reserved handles and the scan).

| | families | how |
|---|---|---|
| **read from the log** (the file's content) | wallet set, legacy id, profile cid, handle of an identity; the `0101` anchor where it is not the lowest wallet (368 of 21,732); reserved handles (370); the `0120` record of a delegation; category names (in number order); the `0701` record of a rating (value, slot index); the rater and its slot (`0707` key); the key of a total (`0704`); which units of a later phase belong to which call | unit content, 24 families' primary records |
| **derived by rule** | principal id (`derived_id(uuid \|\| 0^16, 0, 0x101)`, or `derived_id(word(lowest wallet), 1, 0x101)` for the identities without a legacy id); unit order of the identities (no legacy id first by lowest wallet, then ascending legacy id); wallet order and index; every record of an identity: `0101` (all fields but the anchor), `0102` (via 7), `0103`, `010a`, `0104` (version 1, cid length, `updatedHeight` = block), `0105` (status 1, `since` = `startMs`), `0108`; the reserved handle record (status 2, `since` = `startMs`, `reservedUntil` = u64 max); numbering `0003`/`0004`/`0005` kinds 1, 4, 5 with every `assignedHeight`; the mirrors `0121`, `0122` of a delegation; the category id (`K(T(RepCategory.v1) \|\| K(lowercase name))`) and `0705`; the mirrors `0702`, `0706` of a rating and its `updatedHeight`; the rater budget `0703` (sum of the \|values\| and number of the rater's ratings in that matter) and its `0707`; the totals `0704` (sum and count of non-zero ratings per target and category, **plus an all-categories total with category word 0xff..ff for every matter-1 target**: 18,847 of the 73,792); `0708` (raters per matter, `finishedDay` = the day of the block); the cursor `0115` and the switch `0119` (public constants: file hash, Ethereum freeze block 26,517,182); the `0117` head chain; the kind-1 and kind-4 counters; the number of units per call (compute meter 1,000 per unit against what the earlier system steps left, write meter 8,188 records [INF], first unit always taken) | rules of STATE-TRANSITION V31 plus the two found here (anchor is a file field, all-categories total) |
| **ordinary, not the import** | `0003`/`0004`/`0005` kind 3 (an address that receives a balance, 10 of them at 43556/43557, `predict_sys::numbering`); everything the walk of day 20786 and the roster scan write | executor |

Units per call: derived by the meters for all 137 calls when the compute left of a block is given as in `tests/predict_import.rs` (7,200 at 43511..43516, 2,000,000 otherwise, the walk blocks 43544..43559 take the real count); inside the executor the clean of 43511..43543 and the first-unit rule
give the right count for 43511..43556 and 43558..43559, and, with the walk of day 20786 modelled (docs/EXECUTOR.md "Rule 6 continued"), 43557 (8 units) and 43560 (767) now come out of the meters too.

Block-level result (the executor, run-5 data folder): header roots 37415..=43875 match; the import and its rule-6 schedule entry are exact at the root level for 43511..43647, and the walk of day 20786 (43544..43557) is modelled.

## The file itself (update 15p)

The oracle above was the only source of the unit content until the file turned out to be embedded in the official release binaries (0.29.0, 0.31.6; keccak256 = the schedule's `importFileHash`). `src/import_file.rs` parses it (official layout, `chain-tx/src/identities.rs`), builds the units in the official order (`chain-exec/src/import/identities.rs`: A identities, B reserved handles, C delegations, D1 categories, D2 ratings, D3 raters, D4 totals, E end) and hands them to `predict_import::step` as an `ImportOracle`; `meme-node identities-check` extracts and cross-checks it. The file is private and is never committed. See docs/EXECUTOR.md update 15p.

## What is not known

* The executor models rule 5 (`fork_schedule::MODELLED_RULE`) plus what 43511..43875 showed of rule 6 (the import, the walk of day 20786, the empty 010d pass, the roster scan); rules of rule 6 that no block of that range exercises are not modelled, and there is no state snapshot after
  commit 42594 to start from (run 5 has none newer). The file content of the import is taken from the log, not derived: the order of the units inside a later phase (delegations, categories, ratings, raters, totals) is not observable and the per-call membership is copied.
* Whether the `0901` deletes of the settlement walk of 20786 are the identity move of balances ("the identity has its own
  balance") is open.
* A block-level view: no block item drives the import, so a verifier that skips execution (the light verifier) sees the import
  only as state-root changes it cannot recompute. It counts blocks of rule 6 as partially verified (`docs/FORK-SCHEDULE.md`).
