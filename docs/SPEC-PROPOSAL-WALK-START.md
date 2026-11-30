# Spec proposal: the walk start at 40709 and two rules found behind it (adopted by the spec as V25.1 and V25.2, spec PR #104; this file first called them V23.1 and V23.2, numbers that the spec had already given to the second Mac export and the Rejoin)

Status: proposal from the executor side (meme-node), written while the spec thread was out of usage. Everything below was found by static analysis of public chain
data with the header `state_root` as the only oracle (one hash per candidate write set; `execute::try_variants`, see docs/EXECUTOR.md). Nothing was run from the official
validator. V22 (spec PR #101) is taken as given: `SettleCursor::begin` writes `n_a = n_b := n_c`; at 40709 the walk starts with `(from 20784, to 20785, total 290, n 287)`.
With V22 alone the executor still diverges at 40709 (predicted `ec6a872d..`, header `89d85598..`), and then at 40711 and 40713. Two rules close 40709..40712.

## V25.1 A grant drops the key rows that were already ended before it

Block 40709 carries two section-4 grants (kind 2). The second is for account `c07a67f5..` (authVersion 6 -> 8): one key (`80fbe4c3..`, bps 10,000) that is already the
account's live key at slot 0. Before the block the account has three rows: slot 0 live (`cc588238..`), slots 1 and 2 ended since day 20781 (`0c4ef8b1..`, `3866b74b..`,
`0c13` state 2, end day 0x512d). The earlier rule (V16.2/V11.1: every unlisted key is rewritten with state 2 and the block's day) wrote both ended rows again with end day 20786
and left `0c12.listed` at 3. The state at 41570 (six families, run 1) and the real commits 41581, 41591, ... (every `0c12` write of this account) say `0c12 = keys 1, listed 1`.

Rule (matches the header root of 40709 exactly, and 40710, which has one join):
- A grant that does not list a key whose `0c13` record is already state 2 **removes** that key: `del 0c13[key_id]` and `del 0c14[account|slot]`. A key that is live and not listed is
  still ended as before (state 2, day = the block's day, row kept; verified at 38437). A key listed again is rewritten live as before.
- Wording check against the spec (V25.1): the spec drops a state-2 key only if its ending day lies **before the block day**. The code (`predict_sys::grants`) tests only that the pre-state `0c13` record is
  state 2 and does not compare the ending day; the two differ only for a key ended earlier on the same chain day, which no archived block has.
- `0c12.listed` is the number of rows left (here 1) and `0c15` keeps `keys`.
- Observed only with the dropped rows at the tail of the account's rows (slots 1, 2 of 3). What happens to an interior hole (compaction or renumbering of the later slots) is not
  observed; the executor leaves the rows in place in that case (old behaviour). The spec (V25.1, [BIN]) says the slot is released with the swap-with-last compaction of `list_remove`
  (V11.2: the last `0c14` slot moves into the hole and the moved key's `0c13` slot byte is rewritten); for the tail rows seen at 40709 that is the same as deleting them. The code does not implement the
  interior case, and there is no conformance vector for V25.1 yet.

Evidence: header root of 40709 and 40710 match with the rule and not without it; one variant grid on the 40709 write set (drop the two `0c13` puts and delete the two `0c14` rows,
`0c12.listed` = 1) is the only shape that matches (2 of 8 variants, which differ only in whether the two `0c13` puts are dropped or written as deletes: the same state); the 41570 snapshot `0c12` of the account is then equal.

## V25.2 A state-2 key that holds a unit of the settled day is settled like any key; only a key without a unit retires

The retire rule of SETTLEMENT.md 10 / V14.3 ("a key retires when its `0c13` record is state 2, or its account left the candidate list") was inferred from three events, all keys
without a unit of the settled day. The walk of day 20785 meets the first state-2 key that has one: `67155742..` of account `c8bc8b83..af096605` (retired by the grant of 38437; it kept
voting, and the 41570 snapshot's `0902.issued` pays its share). Its unit `0912[20785|67155742..]` (weight 53,046,975, no proposals) is worth **1,022,794,738,574,991,884,104** wei.
- The model that retires it without paying (V12.4 zeroing and V22.3's sum X taken as given) is short by exactly that amount in `0902.issued` at 41570
  (119,906,759,449,542,284,612,149,568 real, 119,905,736,654,803,709,620,265,464 derived): the retire does not skip the share.
- Settling it as an ordinary key step (share added to the entries and the kind-3 bucket, `0916` header rewritten, unit and `0913` deleted, **no retire**) matches the header root of
  40711 and 40712, and `0902` at 41570 is then equal to the snapshot. A retire that merges the share into key 0 (the retire path with the unit added) does not match the root of 40711.
- So the retire has a condition that the three archived events all satisfied and this one does not: the key has no unit for the day. The binary's trigger is not decoded; the
  executor's rule is `state 2 (or account off the candidate list) and no unit 0912[day|key]`. The key then stays listed under the account until a walk finds it without a unit.
- **What the spec says the binary tests (V25.2 nuance, [BIN]).** The binary does not read the `0912` record at that point: it tests `0916.b >= D` of the account (`b` = newest day for which the account's
  key has a unit; the last settled day of the account is not before the walk day). The spec calls this the account-level form of the same test and does not claim equivalence for an account with several keys.
  The two forms agree on 40711 and on every other step the executor has run (the only state-2 key with a unit in the data is `67155742..`). **The code implements the `0912` form** (`predict_settle::settle`,
  `retires`), not the `0916` form: the wording "the binary tests the `0912` unit" would be wrong, the right wording is "`0912[day|key]` absent, equivalent on the data to `0916.b < D`". Where they could differ
  (a key whose `0916.b >= D` only because of a unit of day D+1 that was created after the key's own step, or an account with several keys) nothing in the archive decides, and the executor has no check for it.

## What is still open after V25

- Block 40713 is closed (it was not the walk or the round finish): the 010d binding scan runs `c1` steps per phase, `c1` = the count of the SECOND pair of the day's item (V13.3 as written; the
  archive items all have 4, the item of day 20786 has 13). With this, 37415..=40717 match. **V26 proposal:** in V11.5 state that the phase bound is that count in the record, not the constant 4
  (phase 1 steps 1..c1 then phase 2 steps 1..c1, the same stored `c1`; 010d at 40713..40718 = phase 1, steps 5..10).
- Block 40718 (cursor `(199, 1) -> (222, 1)`, 23 steps, 010d phase 1 step 10) is the next divergence (predicted `e131a775..`, header `1b99f47b..`). Excluded on its root: any single op removed,
  any other pre-state key deleted, any put turned into a delete, 010d at other steps, walks of 20..26 steps.
- The first 40709 walk-start variants that were tried and are wrong: `n_a, n_b, n_c` in {0, 283, 286, 287, 288, 289, 290}^3 against the unfixed block (343 variants of the unfixed block, none matches: the block also needs V25.1; with V25.1 the V22 value 287 is the one the executor uses and the root matches).
- Cross-check evidence (independent of the root): the 41570 snapshot (652 records, six families) equals the derived state after block 41570 in every record once V22 and V25 are in
  (the derived run is continued past the divergence with `EXEC_CONTINUE`, see docs/EXECUTOR.md), and the derived write sets of 41571..42366 and 42595..43288 equal the real commits
  op for op (the one exception is `0c12` of `c07a67f5..` before V25.1).

## Spec text (as adopted in STATE-TRANSITION.md V25)

> **V25.1** `consensus::auth::apply_items` (grant): for each key of the account's rows that is not listed by the grant: if its `0c13` status is 1 it becomes 2 with the grant's day
> (row kept); if it is already 2 with an ending day before the block day, its `0c13` record is deleted and its `0c14` slot is released (swap-with-last, `list_remove`). `0c12.listed` is the row count after the grant.
> **V25.2** `settle`: a key bucket retires only if (status 2 or the account is off the candidate list) and the key holds no unit of the settled day. A key with a unit is settled as an ordinary key.
> Implementation note: the executor tests `0912[day|key]` absent; the spec says the binary tests `0916.b >= D` (account-level form). Both give the same result on all archived blocks.
