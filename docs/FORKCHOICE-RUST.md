# Fork-choice store and duty timing in Rust

Pure, deterministic Rust models of the validator's fork-choice store (spec `FINALITY.md` sections 13, 14.1 to 14.8, `DUTIES.md`
7.5) and of the proposer's duty timing (`DUTIES.md` 2.7, 2.9, 7.4). Static, spec-derived code: nothing here talks to a network,
reads a clock or runs a validator binary.

| Module | Role |
|---|---|
| `src/consensus/fc_store.rs` | `Store`: block tree, event ingestion (0 tick, 1 block, 2 vote, 4 window, 6 weight map), head selection, justified/finalized pointers, boost, marks |
| `src/consensus/fc_replay.rs` | `FfgTracker` (uses `consensus::ffg::step`) and `replay(data)`: feeds the archived chain to the store |
| `src/consensus/duty_timing.rs` | pre-step lead, primary build window, backup window, wake time, build rounds |
| `tests/forkchoice_replay.rs` | archive replay, runs with `MEME_DATA=<spec>/spec/data` (skips without it) |

The older `src/consensus/forkchoice.rs` (`ghost_head`, `fork_check`) is unchanged; the new store is the stateful version of it.

Tags: **[BIN]** read from the binary (per the spec), **[INF]** inferred by the spec or by this code, **[GAP]** unknown, not guessed.
The same tags are in the code comments.

## What the store does

* **Events.** 0 `Tick{now_ms}` (sets the clock; entering a new slot clears the boost; drops a stale weight map), 1 `Block`
  (tree insert, tag-0 marks from block evidence, boost test, FFG update), 2 `Vote{keys, vote, own}`, 4 `Window{keys, x}`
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
  fold picks the greatest `(subtree weight, root bytes)`.
* **Boost (13.3, DUTIES 7.5).** `(total / slotsPerEpoch) * 40 / 100`, 128-bit, added to the boost block and its ancestors. Set only for a
  block of the current slot arriving inside `17000 * 10000 / 10000` ms; a backup block needs elapsed >= 15000 - 500; primary
  replaces a backup's boost, never the reverse; cleared on a slot tick.
* **Guard flag** constant off (13.4): `guard_allows` is always true, so it is not modelled.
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

`replay()` feeds all 39,346 stored blocks (forks included, parents-format scan) and the votes of every exported body (76,204 distinct
aggregates, committees from the chain's RANDAO mixes) in slot order: at the start of slot s the votes of slot s-1, then the blocks of s.
The FFG record is followed with `FfgTracker` (FINALITY 15.1 to 15.3) and each block carries it as its justified/finalized checkpoints.
Event 6 is sent whenever the store's justified checkpoint moves.

Results (`cargo test --release --test forkchoice_replay`, about 80 s):

* **Head.** After every one of the 43,144 slots the head's ancestor at slot <= s-16 is a canonical block (0 violations); the head itself
  is a canonical block in 43,088 of 43,144 slots (the 56 others are fork blocks that lose a few slots later);
  after the last votes the head is the canonical tip (height 39199, slot 43144).
* **Finality.** The tracker reproduces the first stored 0c1a version of every step it can compare: 54 of 54 (bits, previous and current
  justified, finalized). At the tip the store and the tracker agree: justified epoch 5391, finalized epoch 5390, the spec's
  prediction (FINALITY 15.5).
* No block or vote is rejected; 37 votes are ignored (equal-slot, first seen wins), 43 wait (head not yet known).

What the data cannot show (same limits as the spec): the boost, equal-weight ties, marks and a weight map across a day boundary never
decide anything on the archived chain (FINALITY 13.5, 14.x, 15.6). They are covered by unit tests only.

## Gaps and [INF] choices (listed, not guessed)

1. **Who raises the store's justified checkpoint [INF].** The spec decodes `update` and `best_justified` but not their caller. `Store::add`
   here calls `update(block.unrealized_justified, block.finalized)` and `update(block.justified, ...)`; a candidate with a greater epoch whose
   block is known and on the finalized chain becomes `best_justified(candidate)`. The binary may differ in when it does this.
2. **Which BlockInfo word is "unrealized" [INF]** (+0x30 vs +0x80). The replay stores the same checkpoint in both, so the pull-up is not exercised.
3. **Boost window edge [INF].** The spec says "within"; code uses `elapsed < window`. Replay arrival time = slot start + 500 ms and primary
   (no per-block arrival or backup flag is archived), so replay never sets a backup boost.
4. **Reject codes [GAP].** Only code 2 (target epoch) is known; the order of the other admission checks is the order of the spec text.
5. **Unknown parent, parking, pruning [GAP].** A block with an unknown parent is rejected, not parked; there is no pruning, no tag-1 mark
   (`prune_with`), no `restore`/disk marks, and no admission test against the finalized checkpoint.
6. **Event-6 producer timing [INF].** The binary fills a queue from `Core::follow`'s Finalization result; here the driver emits event 6
   whenever the store's justified checkpoint moves (the epoch check at 0x102c25494 only accepts a map of that epoch). `total` is the sum of
   the map [INF]; inactive keys carry weight 0.
7. **Per-day weights in the replay [GAP].** The archive has no exact per-day weights (the `rosters/*.ce` day files do not reproduce the stored
   finality records: 53 of 54 steps differ), so the replay uses the live registry roster (`roster-current-20784.json`, `active` flags) for
   every day, like `report::ffg_tally`. With it 54 of 54 steps match. The day-boundary rule is therefore tested by the unit test only.
8. **FFG X-day [INF].** The step's X is the active weight total of the roster of the first slot of T (15.4: indistinguishable on the archive).
   A side block inherits its parent's FFG record (its own votes are not tallied).
9. **Marks' producers.** No evidence item exists in the archive, so replay blocks carry no evidence; event 4's hold bundle (`x`, 14.7) is not
   interpreted: `Window` only stores the u64.
10. **Vote delivery order [INF].** The binary's order of gossip votes and blocks is not archived; replay delivers a slot's votes at the start of
    the next slot. First-seen-wins makes equal-slot conflicts order dependent (37 cases ignored).
11. **Duty timing.** How often the scheduler passes (and so whether `next_wake_ms` is a sleep bound or a poll interval) is open, as is the exact
    "primary block missing" and "hold" flag sources; the functions take them as inputs.
12. **Spec checkout.** The spec repo could not be fetched from this sandbox (git access to it is refused here); the checkout as found was used.
