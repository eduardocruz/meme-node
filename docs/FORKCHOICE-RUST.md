# Fork-choice store and duty timing in Rust

Pure, deterministic Rust models of the validator's fork-choice store (spec `FINALITY.md` sections 13, 14.1 to 14.8, 15.8, 15.9, 15.10 incl. 15.10.8, `DUTIES.md`
7.5) and of the proposer's duty timing (`DUTIES.md` 2.7, 2.9, 7.4). Static, spec-derived code: nothing here talks to a network,
reads a clock or runs a validator binary.

| Module | Role |
|---|---|
| `src/consensus/fc_store.rs` | `Store`: block tree, event ingestion (0 tick, 1 block, 2 vote, 4 window, 6 weight map, 7 start record), block gate, head selection, justified/finalized pointers, boost, marks, `prune_with`; `Choice` (vote parking); `Core::steps` (call order, event-6 queue, refusal ring) |
| `src/consensus/fc_replay.rs` | `FfgTracker` (uses `consensus::ffg::step`), `DayRosters` and `replay_with(data, RosterSource)`: feeds the archived chain to `Core::steps`, one call per slot |
| `src/consensus/duty_timing.rs` | pre-step lead, primary build window, backup window, wake time, build rounds, `modelled_arrival_ms` (stand-in for the block-event arrival stamp) |
| `tests/forkchoice_replay.rs` | archive replay (exact day-20784 roster) and the `.ce` negative control, run with `MEME_DATA=<spec>/spec/data` (skip without it) |

The older `src/consensus/forkchoice.rs` (`ghost_head`, `fork_check`) is unchanged; the new store is the stateful version of it.

Tags: **[BIN]** read from the binary (per the spec), **[INF]** inferred by the spec or by this code, **[GAP]** unknown, not guessed.
The same tags are in the code comments.

## What the store does

* **Events.** 0 `Tick{now_ms}` (sets the clock; entering a new slot clears the boost; drops a stale weight map), 1 `Block`
  (block gate, tree insert, tag-0 marks from block evidence, boost test, `update` calls, FINALITY 15.9, 15.10), 2 `Vote{keys, vote, from_block}`,
  4 `Window{keys, x}` (tag-3 marks), 6 `Weights(WeightMap)`, 7 `Start(StartRecord)`. Events 3 and 5 are never constructed by 0.27.1
  (FINALITY 14.8) and do not exist here, so there are no tag-2 marks and no purge. `Store::new` is the engine's base block (anchor =
  justified = finalized, epoch 0; an all-zero root is refused as "a block root of zero"); the start record is a separate event.
* **Start-record gate, event 7 (15.10.1).** `Store::install_start`: accepted iff no record is installed (`Store+0x58 == 0`) and the tree holds at
  most one block (`Store+0x2b8 <= 1`); then `Store+0x58 := 1` and the record is kept. The record is 9 words at `Store+0x60..+0xa8`
  (15.10.8 pin 4 [BIN]): root (words 0..3), word 4 (`+0x80`, never read by a gate, carried as `StartRecord::word4`), floor slot (word 5,
  `Store+0x88`), a B-tree (root, height, len) at `Store+0x90`. Otherwise the Error effect "a release checkpoint after
  blocks were added" (`Reject::ReleaseAfterBlocks`) and no change: a second record, or one after two blocks, is an error, not a silent
  ignore. `StartRecord` models those words: the release root (code 5), word 4 (unused), the floor slot and the key set below the floor
  (`Store+0x90`). The gate tests the block's `NewBlock+0x30` key against that tree (parent keys of pre-release blocks, [INF] confirmed by
  15.10.8). `StartRecord::checkpoint_at` (`Release::checkpoint_at`, 0x1030f1f80) returns its argument when the tree is empty [BIN]; with a
  non-empty tree the remap is not decoded, so it is the identity there too [GAP].
* **Block gate and refusal codes (15.10.2).** `Store::add` never refuses; the event-1 arm does, with `Store::refuse`. `Store::gate_block`
  runs the checks in the binary's order on the key (the 32 bytes at `NewBlock+0x30`, the parent link): zero key = Error
  (`Reject::ZeroBlockRoot`, not a refusal); **1** key not in the tree; **2** `block.slot <= parent.slot`; **3** `block.slot > slot_at(clock)`;
  **4** the key's ancestor at the first slot of the finalized epoch is not the finalized root; **5** a start record is installed, the finalized
  block's slot is below the floor, and (block slot < floor and the key is not in the pre-floor set) or (block slot >= floor and the key's
  ancestor at the floor is not the release root). Only this gate refuses. A refusal drops the block and records `Refused{root, code}`
  (`take_refusal`); code 4 also records the block's own finalized pair as a fetch request when its epoch is >= the store's and the root
  differs. `Core::refuse` only counts (saturating `refused_total`) and keeps a ring of 16 records, oldest dropped. A block already in the tree
  is `Reject::Duplicate` after the gate (not a gate code). **Walk invariant (15.10.8 pin 6):** the walks of codes 4 and 5 are `ancestor_at`;
  the binary's walk ends in `unwrap_failed` when a parent link is missing, so a walk past the tree root is a panic path. Code 1 refuses an
  unknown key before any walk, and after a prune the root is the finalized block, so accepted parents reach it. Where a walk would still pass
  the root (a base block above the first slot of its own finalized epoch) the port returns `Reject::WalkPastRoot` (not a refusal code, not
  counted, nothing changes) instead of the former "a base block above the slot is its own ancestor" stand-in. Test
  `gate_walk_never_passes_the_root_after_a_prune`.
* **Vote results and parking (15.10.3).** `Store::classify_vote` returns `(al, dl)` in the binary's order: (2,0) target epoch not current and not
  current-1 for a gossip vote (a block-borne vote, `from_block`, is not bound; a zero target root means epoch 0 and the justified root);
  gossip (3,0) / block-borne (1,0) head or target not in the tree; (2,1) target block slot above the vote slot; (2,2) head's ancestor at the target
  epoch's first slot is not the target; gossip (3,1) / block-borne (2,3) vote slot not yet past; else (0,0). `Choice::offer` keeps **only al 3**
  results, in arrival order, at most 1,024 (`HOLD_LIMIT`; the rest are dropped and counted, `dropped()`). Applied, ignored, dropped and block-borne
  results are never kept. `Choice::reoffer` (called by `Core::steps` after the tick when the store's slot changed) takes the held vector and offers
  **every** vote again, one by one in arrival order (15.10.8 pin 2: the `partition` has no predicate); `offer` parks again whatever returns al 3,
  so `Store::vote` does the filtering and the 1,024 cap applies anew. A vote that now classifies as dropped (e.g. its target epoch is no
  longer current or previous) leaves. Per key (0,0): a key with any mark, or whose latest message has a target epoch >= the vote's, is
  skipped; otherwise the message is replaced (pin 1: the single compare is on the TARGET EPOCH, `jbe skip`, no slot compare).
* **`prune_with` (15.10.4, 15.10.5, 15.10.8 pin 3).** Called from `update` whenever the finalized checkpoint moves. Keep predicate
  (`prune_keep`, closure 0x102c37160): a block is kept unless its parent is the root and it is off the ancestor set; unreachable blocks then
  go (rebuild [INF]), so the tree ends as the finalized root's subtree. Root = the tree's current root, ancestor set = the path from the
  finalized root up to it [INF reading]; a prune to the root itself keeps everything. `Store+0x238/+0x260` are re-derived from the kept
  blocks, votes stay, and **the weight map is never touched** (only event 6 replaces it; the clock and block arms invalidate it, 14.8). Marks are rebuilt: every tag-1 or
  tag-3 mark is re-added as **tag 1** (`Mark::Pruned(payload)`, absorbing: it replaces the key's set and refuses all later inserts), a tag-0 mark is
  re-added only if its block root is kept, else it vanishes. Tag 2 does not exist. The head does not depend on the tag, only `add_mark` does.
* **`Core::steps` order (15.10.6).** (1) tick, (2) re-offer of held votes (only on a slot change), (3) window items (events 4), (4) follow (`Core::follow`, the **only** producer of the event-6 queue, 15.10.8 pin 7; a tick never enqueues, test
  `ticks_never_fill_the_event_6_queue`): the Finalization results' checkpoints fill the queue, FIFO and de-duplicated, (5) block round: events 1 for the blocks, then events 2 for
  the votes (`from_block` or gossip inbox order), (6) the queue drains front to back (an entry whose epoch differs from the store's justified epoch is
  refused, 14.8). Consequences covered by tests: a block of the slot the tick enters is not from the future; held votes see blocks of the same call only
  one slot change later; a window mark applies to the votes of the same call; a map for a checkpoint that this call's block just made justified is
  accepted in the same call.
* **Store tag 0** (`Store+0`): `weights == None`. Head selection then returns the justified checkpoint's own root, as the binary does
  (14.8). Tag 1 = a map installed. An event-6 map is accepted only if its epoch equals the store's justified epoch; whenever the
  justified checkpoint moves, a map built for another epoch is dropped (tag back to 0) until the next event 6.
* **Event-6 map, FINALITY 14.7.** `weight_map_for_checkpoint` builds it with `roster_of(day_of(epoch_start(checkpoint.epoch)))`: the UTC
  day of the checkpoint's first slot, not the day of any vote's slot. At a day boundary, votes of day D+1 are weighed with the roster
  of day D until the checkpoint carried by the next event 6 lies in day D+1. Unit test
  `day_boundary_weight_map_uses_the_checkpoint_epoch_day` runs the same votes through a checkpoint in the last epoch of day D and in the
  first epoch of day D+1 and shows the head flips with the map, not with the votes' slot.
* **Vote admission (13.2, replaced by the result table of 15.10.3, see below).**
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
* **Marks.** Tag 0 (block-borne evidence, payload block root), tag 3 (event 4, payload u64) and tag 1 (only from `prune_with`). Tags 0 and 3 are
  plain set inserts (14.2 b); a set holding tag 1 refuses inserts. Any mark zeroes the key's weight for all heads; `total` and the boost do not change.

## Duty timing (`duty_timing.rs`, DUTIES 2.9 net timing model)

* pre-step state at `slot_start - 2000` ms (saturating), a state precompute only;
* primary: build at the first duty pass in `[t0, t0 + 500]`, skipped (note 5) if the first pass is later; no sleep to `t0 + 500`;
* backup (rule >= 4, `backupDelayMs` 15000): no stagger, every rank shares `[15000, 17000)` ms (`[16000, 17000)` with the hold flag);
  `backup_call` returns the binary's codes 9, 7, 10, 3, 0, 1, 2, 4 in the order of DUTIES 2.7;
* at most 5 build attempts; rounds 0 to 3 retry with the refused item dropped, round 4 starts from empty contents;
* `next_wake_ms` = min(next pre-step time, backup time, ahead release).

## Archive replay result

`replay()` feeds all 39,346 stored blocks (forks included, parents-format scan) and the votes of every exported body (76,195 distinct
aggregates, committees from the RANDAO mix of epoch E-2 read from the chain that ends at the vote's head: `ForkMixes::draw_mix`, the last block on that chain with slot/8 <= E-2, a canonical head older than that included; an unarchived head is replaced by the including block) in slot order: at the start of slot s the votes of slot s-1, then the blocks of s.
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
* No block or vote is rejected; 41 votes are ignored (first seen wins within a target epoch), 43 wait (head not in archive); no event 6 arrives stale.
  Since spec PR 80 (re-offer without predicate) the 43 parked votes are offered again at every slot change (`votes_reoffered` 477) and leave
  when their target epoch is no longer current or previous: `votes_held_at_end` is 0 (was 43). The first-offer counters are unchanged.

What the data cannot show (same limits as the spec): the boost, equal-weight ties, marks and a weight map across a day boundary never
decide anything on the archived chain (FINALITY 13.5, 14.x, 15.6). They are covered by unit tests only.

## Closed by spec PR 77 (FINALITY 15.10)

Start-record gate, refusal codes 1 to 5, vote result table and parking (cap 1,024, re-offer on a slot change), `prune_with` marks as tag 1,
the `Core::steps` call order, and arrival time and backup flag as inputs of the block event. Archived results are unchanged: step outcome 54 of 54,
A and B 53 of 53, versions 380 of 380, head canonical in 43,088 of 43,144 slots, 0 deep reorgs, 0 refusals. The only counter that moved is the
number of ignored votes (37 to 41): four votes of a key for a later slot of an epoch it had already voted in are now ignored (the stored message is
replaced only by a greater target epoch, 15.10.3); the head did not change. 43 gossip votes of heads absent from the archive stay parked to the end.

## Closed by spec PR 80 (FINALITY 15.10.8, the seven pins of meme-node #54)

1. **Per-key replace:** compare on the target epoch only (skip when `<=` the stored one, replace when strictly greater, no slot compare). The
   port already did this; the text and comments now cite the binary (`cmp rax,[r13]; jbe skip`, 0x102c2d2c9) and the old "ambiguous pin" is closed.
2. **Re-offer:** no predicate; every held vote is offered again on a slot change and `offer` re-parks those still returning 3 (`Choice::reoffer`).
3. **`prune_with`:** the keep predicate `prune_keep` (parent is the root and not on the ancestor set: dropped) and no write to the weight map.
4. **Start record:** 9 words (`StartRecord::word4` added, unread), the gate tests the block key against the B-tree at `Store+0x90` (parent keys
   confirmed), `checkpoint_at` is the identity on an empty tree.
5. **Arrival time and backup flag:** unchanged, the binary takes both from the caller; `NewBlock.arrival_ms`/`backup` stay inputs and the replay's
   `modelled_arrival_ms` stays a documented stand-in (500 / 15,000 / 16,000 ms are model inputs, not binary facts).
6. **Walk past the root:** a panic path in the binary; here `Reject::WalkPastRoot`, with the invariant and tests above.
7. **Event-6 feeder:** only `Core::follow` fills the queue, never a tick.

Archived results after the port: step outcome 54 of 54, A and B 53 of 53, versions 380 of 380, head canonical in 43,088 of 43,144 slots, 0 refusals.
Ignored votes: 41 (unchanged), waiting 43 (unchanged); the only counters that moved are `votes_reoffered` (0 to 477) and `votes_held_at_end` (43 to 0).

## Gaps and [INF] choices (listed, not guessed)

1. **Closed by 15.9 and 15.10:** who raises justified/finalized (only `update`, strictly), which BlockInfo word is unrealized (`+0x80`), the boost
   window edge, the start-record gate and its use in the block gate (code 5). Still open: `update` also checks a candidate checkpoint against
   `Release::checkpoint_at` (0x1030f1f80) when a start record is installed (0x102c2d964/972); the spec decoded only the empty-tree case (identity),
   not the value side or the remap, so `update` ignores the record. The set at `Store+0x90` is modelled as the parent keys a block below the floor
   may hang from (confirmed by 15.10.8); the stored word 4 is never read and its meaning is not decoded.
2. **Unrealized pair of a block in the replay [GAP].** The archive stores no unrealized checkpoints, so the replay passes the realized pair as both:
   the pull-up path (call ii and the tick) is covered by unit tests only. **Arrival and backup flag (15.10.7, confirmed unchanged by 15.10.8 pin 5):** they are inputs of the block event
   (`NewBlock.arrival_ms`, `NewBlock.backup`), stamped by the caller (gossip: local receipt time and the proposer's wire flag [INF]; restart base block:
   arrival 0, flag 0; sync and own proposals unresolved). The archive stores neither, and the flag cannot be derived without the per-slot voter pool
   and accounts, so the replay keeps the stand-in "primary, slot start + 500 ms" through `fc_replay::block_stamp` /
   `duty_timing::modelled_arrival_ms` (which also gives the backup stamp slot start + 15,000 ms, 16,000 with the hold flag, for tests).
   It never grants a boost a real node would refuse and cannot reproduce a late or backup block; 96 of 96 forks do not depend on it (15.6).
3. **Boost, ties, marks, day boundary, gates** never decide anything on the archived chain (FINALITY 13.5, 15.6, 15.10): unit tests only.
4. **15.10.3 details.** Closed by 15.10.8 pin 1 (target-epoch compare, see above); 13.2 was wrong. The (2,1) test is on the TARGET block's slot
   (13.2 spoke of the head's slot), and a block-borne vote is not bound to the current or previous epoch (`from_block`). Known limit [INF]:
   the stored epoch's field offset inside the 0x28-byte map value was not re-derived (the register identity is the evidence).
5. **Held-vote partition.** Closed by 15.10.8 pin 2 (no predicate). Still [INF]: the al-to-effect mapping (only al 3 produces the park effect).
   The other partition of `Core::steps` (deferred block queue, `Core+0xf60`, ready = stamp `<=` now) is not part of this model.
6. **Prune keep rule.** Closed in form by 15.10.8 pin 3, still [INF] in two readings: which block is "the root" of the predicate and what
   `ancestors_at` is called on. The port reads them as the tree's current root and the path from the finalized root to it, the only reading that
   keeps the finalized root's children (15.10.4); the final ExtractIf/Topo rebuild is modelled as "reachable from the finalized root". With it refusal
   code 4 is reachable only when the finalized root is set without the prune (unit test sets the field) or the root's slot is above its epoch's
   first slot (then the walk would pass the root: `Reject::WalkPastRoot`). `restore` and the marks file are not modelled.
7. **Event-6 producer [BIN, 15.10.8 pin 7].** Only `Core::follow` fills the queue, from the Finalization results (all checkpoints of the vector);
   ticks never do. The replay has no Finalization results, so its `follow` input is a stand-in: the store's new justified checkpoint of the previous call. A queued map is accepted only if its epoch equals the store's justified epoch (0x102c25494).
   `total` is the sum of the map [INF]; inactive keys carry weight 0. How often `Core::steps` runs per slot is not known; the replay makes one call per
   slot and has no tick-borne queue entry (a justified move by the epoch tick has no Finalization result; on the archive it never happens).
8. **Per-day weights in the replay [GAP for days other than 20784].** Only chain day 20784's roster is archived exactly with `active` flags; days before
   it resolve to it (a stand-in that affects no compared step: they all lie in day 20784, and the compared states agree), and day 20785 (needed by the
   spec's 55th step, FINALITY 15.8, and by votes after midnight) has no per-key weights in the archive (`active-keys-20785.json` lists keys without
   weights). The `rosters/*.ce` files are TDH-cycle rosters and do not reproduce the stored records.
9. **FFG X-day [INF].** The step's X is the active weight total of the roster of the day of the first slot of T (15.8: indistinguishable on the archive
   at a boundary; the one boundary step passes under either day). A side block inherits its parent's FFG record (its own votes are not tallied).
10. **Marks' producers.** No evidence item exists in the archive, so replay blocks carry no evidence; event 4's hold bundle (`x`, 14.7) is not
    interpreted: `Window` only stores the u64 (tag-3 payload, meaning not named in the binary).
11. **Vote delivery order [INF].** The binary's order of gossip votes and blocks is not archived; replay delivers a slot's votes at the start of the
    next slot, in the block round after that slot's blocks (15.10.6). First-seen-wins within a target epoch makes conflicts order dependent
    (41 cases ignored).
12. **Duty timing.** How often the scheduler passes (and so whether `next_wake_ms` is a sleep bound or a poll interval) is open, as is the exact
    "primary block missing" and "hold" flag sources; the functions take them as inputs.
13. **Spec checkout.** Pinned to eduardocruz/6529-validator-binary PR 80 (`FINALITY.md` 13.1, 14.7, 15.8, 15.9, 15.10 incl. 15.10.8; vectors
    `conformance/vectors/prune_keep.json`). Item 8 of 15.10.8 (tag-3 payload `x`, tag-1 producer other than `prune_with`) stays unnamed and has no effect on the head.

## Notes on inputs the port does not interpret

* **Tag-3 marks are dead code in this build.** Event 4 (hold window) can write a tag-3 mark, and `prune_with` turns it into the absorbing
  tag-1 mark, but nothing in the archive or the replays ever sends event 4 and no gate reads a tag-3 mark; it is implemented for
  completeness (FINALITY 15.10.5) and not exercised. Nothing is ported beyond what `fc_store.rs` already does.
* **`Release+0x20` (`StartRecord::word4`) is an opaque u64**: carried through `Event::Start` and returned by `Store::start_record`
  bit for bit, never interpreted (unit test `release_word_0x20_round_trips_untouched`).
* **Arrival stamps come from the producer.** A block's arrival time (and the proposer's backup flag) exists only in the node that
  received it; a header carries none. The replay therefore models them (`duty_timing`, 500 ms after the slot start, no backup
  boost) and they stay model inputs, not verified data.
