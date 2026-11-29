# Fork-choice store and duty timing in Rust

Pure, deterministic Rust models of the validator's fork-choice store (spec `FINALITY.md` sections 13, 14.1 to 14.8, 15.8, 15.9, `DUTIES.md`
7.5) and of the proposer's duty timing (`DUTIES.md` 2.7, 2.9, 7.4). Static, spec-derived code: nothing here talks to a network,
reads a clock or runs a validator binary.

| Module | Role |
|---|---|
| `src/consensus/fc_store.rs` | `Store`: block tree, event ingestion (0 tick, 1 block, 2 vote, 4 window, 6 weight map), head selection, justified/finalized pointers, boost, marks |
| `src/consensus/fc_replay.rs` | `FfgTracker` (uses `consensus::ffg::step`), `DayRosters` and `replay_with(data, RosterSource)`: feeds the archived chain to the store |
| `src/consensus/duty_timing.rs` | pre-step lead, primary build window, backup window, wake time, build rounds |
| `tests/forkchoice_replay.rs` | archive replay (exact day-20784 roster) and the `.ce` negative control, run with `MEME_DATA=<spec>/spec/data` (skip without it) |

The older `src/consensus/forkchoice.rs` (`ghost_head`, `fork_check`) is unchanged; the new store is the stateful version of it.

Tags: **[BIN]** read from the binary (per the spec), **[INF]** inferred by the spec or by this code, **[GAP]** unknown, not guessed.
The same tags are in the code comments.

## What the store does

* **Events.** 0 `Tick{now_ms}` (sets the clock; entering a new slot clears the boost; drops a stale weight map), 1 `Block`
  (tree insert, tag-0 marks from block evidence, boost test, `update` calls, FINALITY 15.9), 2 `Vote{keys, vote, own}`, 4 `Window{keys, x}`
  (tag-3 marks), 6 `Weights(WeightMap)`. Events 3 and 5 are never constructed by 0.27.1 (FINALITY 14.8) and do not exist here, so
  there are no tag-2 marks and no purge. Event 7 is `Store::new` (anchor = justified = finalized, epoch 0; an all-zero root is refused).
* **Store tag 0** (`Store+0`): `weights == None`. Head selection then returns the justified checkpoint's own root, as the binary does
  (14.8). Tag 1 = a map installed. An event-6 map is accepted only if its epoch equals the store's justified epoch; whenever the
  justified checkpoint moves, a map built for another epoch is dropped (tag back to 0) until the next event 6.
* **Event-6 map, FINALITY 14.7.** `weight_map_for_checkpoint` builds it with `roster_of(day_of(epoch_start(checkpoint.epoch)))`: the UTC
  day of the checkpoint's first slot, not the day of any vote's slot. At a day boundary, votes of day D+1 are weighed with the roster
  of day D until the checkpoint carried by the next event 6 lies in day D+1. Unit test
  `day_boundary_weight_map_uses_the_checkpoint_epoch_day` runs the same votes through a checkpoint in the last epoch of day D and in the
  first epoch of day D+1 and shows the head flips with the map, not with the votes' slot.
* **Vote admission (13.2).** target epoch = current epoch, or current-1 for non-own votes (else reject, code 2); head unknown: wait;
  head slot above vote slot: reject; target root must be the head's ancestor at the first slot of the target epoch; a vote of the
  current or a future slot waits. Then, per key: skip keys with any mark; replace the stored vote only for a strictly greater slot
  (equal slot ignored, first seen wins).
* **Head (13.1).** From the justified root; own weights = sum of key weights per head, skipping marked keys, keys without a weight and
  votes whose head is not in the tree; subtree sums; viable children only (finalized-ancestor test and the justified-epoch test);
  fold picks the greatest `(subtree weight, root bytes)`. The justified-epoch test reads BlockInfo `+0x30` for a block of the current
  or a later epoch and `+0x80` for an older one; **`+0x30` is the REALIZED checkpoint and `+0x80` the UNREALIZED one** (15.9 item 2;
  13.1 had them swapped), so only blocks of past epochs are judged by their pulled-up checkpoint.
* **Who moves justified/finalized (15.9 item 1).** Only `Store::update`, and only on a strictly greater epoch: finalized candidate
  installed iff epoch > store's and the block is in the tree (then, if the justified root no longer has the new finalized root as
  ancestor at the finalized epoch's first slot, `justified := best_justified(finalized)`); justified candidate installed as given iff it
  descends from the finalized root, its epoch is strictly greater and the guard allows (always). All-zero candidate = the anchor.
  Callers: `add` with the realized pair (every block), `add` with the unrealized pair only if the block's epoch is below the current
  epoch (pull-up), the tick for every epoch boundary crossed with the best unrealized pair seen (`Store+0x238/+0x260`, raised only by
  `add` on a strictly greater epoch), and the start-record bootstrap (`Store::new`). Votes never move them. `best_justified`
  takes the realized checkpoint of every descendant and the unrealized one only of past-epoch descendants.
* **Boost (13.3, 15.9 item 3, DUTIES 7.5).** `(total / slotsPerEpoch) * 40 / 100`, 128-bit, added to the boost block and its ancestors. Set only for
  a block of the current slot whose offset `max(arrival, slot start) - slot start` is in `0..=16999` ms (`offset < 17000*10000/10000`,
  whole ms, upper edge exclusive); a backup block also needs `offset >= 15000 - 500 = 14500` (inclusive); a primary replaces a
  backup holder, a backup never replaces a holder, a second primary never replaces the first; cleared on a slot tick.
* **Guard flag** constant off (13.4): `guard_allows` is always true, so it is not modelled.
* **Event 6 timing (15.9 item 4).** The binary builds it in `Core::steps` after tick 0 and after the block round, from a queue filled
  by the block whose import produced the checkpoint: it reaches the store at the next call. The replay does the same (queue per
  slot call); between a justified change and the matching event 6 the head is the justified checkpoint itself.
* **Marks.** Tag 0 (block-borne evidence, payload block root) and tag 3 (event 4, payload u64). Plain set insert (14.2 b). Any mark zeroes
  the key's weight for all heads; `total` and the boost do not change.

## Duty timing (`duty_timing.rs`, DUTIES 2.9 net timing model)

* pre-step state at `slot_start - 2000` ms (saturating), a state precompute only;
* primary: build at the first duty pass in `[t0, t0 + 500]`, skipped (note 5) if the first pass is later; no sleep to `t0 + 500`;
* backup (rule >= 4, `backupDelayMs` 15000): no stagger, every rank shares `[15000, 17000)` ms (`[16000, 17000)` with the hold flag);
  `backup_call` returns the binary's codes 9, 7, 10, 3, 0, 1, 2, 4 in the order of DUTIES 2.7;
* at most 5 build attempts; rounds 0 to 3 retry with the refused item dropped, round 4 starts from empty contents;
* `next_wake_ms` = min(next pre-step time, backup time, ahead release).

## Archive replay result

`replay()` feeds all 39,346 stored blocks (forks included, parents-format scan) and the votes of every exported body (76,195 distinct
aggregates, committees from the chain's RANDAO mixes) in slot order: at the start of slot s the votes of slot s-1, then the blocks of s.
The FFG record is followed with `FfgTracker` (FINALITY 15.1 to 15.3, 15.8) and each block carries it as its (realized) justified/finalized
checkpoints. Event 6 is queued when the store's justified checkpoint moves and delivered at the next slot's call, after its tick and
block round (15.9 item 4).

Results (`cargo test --release --test forkchoice_replay`, about 80 s):

* **Head.** After every one of the 43,144 slots the head's ancestor at slot <= s-16 is a canonical block (0 violations); the head itself
  is a canonical block in 43,088 of 43,144 slots (the 56 others are fork blocks that lose a few slots later);
  after the last votes the head is the canonical tip (height 39199, slot 43144).
* **Finality, outcomes.** The tracker reproduces the first stored 0c1a version of every step it can compare: 54 of 54 (bits, previous and
  current justified, finalized).
* **Finality, stored tallies (15.8).** Each credited key weighs its roster weight of the day of the vote's own slot (0 if inactive), fixed at
  its first credit per (T, key); X = active weight of the roster of the day of epoch T's first slot. With the exact day-20784 roster
  (`roster-current-20784.json`; every one of the 54 compared steps, T = 5166..5219, lies in day 20784, so no other day is needed):
  **A and B equal the stored record on 53 of 53 steps** (the 54th compared group is the mid-epoch snapshot at height 37414, not a step
  block), and **all 380 distinct stored 0c1a versions appear in order among the replayed versions (380 of 380)**. With the archived
  `rosters/*.ce` day files under the same 15.8 rules (negative control, test `archive_replay_ce_rosters_are_not_the_chain_rosters`):
  outcomes 1 of 54, A 0 of 53, B 50 of 53 (B is 0 or tiny right after a step), versions 0 of 380: they are TDH-cycle rosters (other key
  sets, no `active` flags), not the chain's 0c17 day records. The step at height 37846 (T = 5220, X from day 20785 = 631,340,065, the
  spec's 55th) is not in this repo's 380-version fixture, and the day-20785 per-key weights are not archived.
  At the tip the store and the tracker agree: justified epoch 5391, finalized epoch 5390, the spec's
  prediction (FINALITY 15.5).
* No block or vote is rejected; 37 votes are ignored (equal-slot, first seen wins), 43 wait (head not yet known); no event 6 arrives stale.

What the data cannot show (same limits as the spec): the boost, equal-weight ties, marks and a weight map across a day boundary never
decide anything on the archived chain (FINALITY 13.5, 14.x, 15.6). They are covered by unit tests only.

## Gaps and [INF] choices (listed, not guessed)

1. **Closed by 15.9 (was [INF]):** who raises justified/finalized (only `update`, strictly; callers listed above), which BlockInfo word is
   unrealized (`+0x80`; `+0x30` realized) and the boost window edge (`0..=16999` ms, backup `>= 14500`). Remaining detail: a further
   gate keyed on the start record (`Store+0x58 == 1`, compare with `Store+0x88`, 0x102c2d964..0x102c2d99b, finalized path) was not
   decoded by the spec [INF: bootstrap only]; `Store::new` takes the anchor as justified and finalized at epoch 0 and models nothing more.
2. **Unrealized pair of a block in the replay [GAP].** The archive stores no unrealized checkpoints (what a block's state would justify
   if the epoch ended now), so the replay passes the realized pair as both: the pull-up path (call ii and the tick) is covered by unit
   tests only. The `arrival` of a block is the driver's local clock reading and is not archived either (replay: slot start + 500 ms,
   primary, so no backup boost occurs).
3. **Boost, ties, marks, day boundary** never decide anything on the archived chain (FINALITY 13.5, 15.6): unit tests only.
4. **Reject codes [GAP].** Only code 2 (target epoch) is known; the order of the other admission checks is the order of the spec text.
5. **Unknown parent, parking, pruning [GAP].** A block with an unknown parent is rejected, not parked; there is no pruning, no tag-1 mark
   (`prune_with`), no `restore`/disk marks, and no admission test against the finalized checkpoint.
6. **Event-6 producer [INF].** The binary fills the queue from `Core::follow`'s Finalization result (all checkpoints in the vector); the
   replay queues the store's new justified epoch. A queued map is accepted only if its epoch equals the store's justified epoch
   (0x102c25494). `total` is the sum of the map [INF]; inactive keys carry weight 0. How often `Core::steps` runs per slot is not
   known; the replay makes one call per slot.
7. **Per-day weights in the replay [GAP for days other than 20784].** Only chain day 20784's roster is archived exactly with `active`
   flags; days before it resolve to it (a stand-in that affects no compared step: they all lie in day 20784, and the compared states
   agree), and day 20785 (needed by the spec's 55th step, FINALITY 15.8, and by votes after midnight) has no per-key weights in the
   archive (`active-keys-20785.json` lists keys without weights). The `rosters/*.ce` files do not reproduce the stored records.
8. **FFG X-day [INF].** The step's X is the active weight total of the roster of the day of the first slot of T (15.8: indistinguishable
   on the archive at a boundary; the one boundary step passes under either day).
   A side block inherits its parent's FFG record (its own votes are not tallied).
9. **Marks' producers.** No evidence item exists in the archive, so replay blocks carry no evidence; event 4's hold bundle (`x`, 14.7) is not
   interpreted: `Window` only stores the u64.
10. **Vote delivery order [INF].** The binary's order of gossip votes and blocks is not archived; replay delivers a slot's votes at the start of
    the next slot. First-seen-wins makes equal-slot conflicts order dependent (37 cases ignored).
11. **Duty timing.** How often the scheduler passes (and so whether `next_wake_ms` is a sleep bound or a poll interval) is open, as is the exact
    "primary block missing" and "hold" flag sources; the functions take them as inputs.
12. **Spec checkout.** Pinned to eduardocruz/6529-validator-binary main at PR 73 (`FINALITY.md` 13.1, 14.7, 15.8, 15.9).
