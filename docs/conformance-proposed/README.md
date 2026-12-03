# Proposed executor vectors: prune (8.3) and walk retry (8.2)

`executor_prune_walk.json` has the same shape as spec `conformance/vectors/executor_0604_0606.json` (kind `exec0604.tx`, `input.op/tx/ctx/pre`, `expected.code/detail/reads/new_bytes/ru/writes`). Every vector carries `"source": "static-model, unverified"`: the expected side is the output of this repo's executor, built from static reading of the 0.29.0 x86_64 binary. **No chain data contains a prune or a walk retry.** The spec thread should check them against its own model. All data is synthetic (the ids and amounts of the spec's own vectors).

Additions to the shape (all optional, ignored by other vectors):
* `pre.history_times`: time (first u64) of 0604 row `hist_start + i`; default "never old enough to prune".
* `pre.listed_active`: `{"<slot>": active byte}`: the entry of the voter's vote at that list slot exists with that active byte (the walk reads it).
* `pre.decision.ended_height`: the 0601 `endedHeight`.
* `input.hooks.walk_retry`: true runs the walk retry (default off in the executor: it stops with a named Gap).
* `expected.extra_work`: work that is not 3,700-read work (the walk's `charge_walk`); `reads` then excludes it. A delete is `"op": "del"`; a 0603 put carries `fields` (`hist_start`, `hist_count`, ...) instead of a value.

Base: the spec vector "V93 [BIN] v history row 146" (first vote, credit source 1, N = 3, so 3 reads) for the prune vectors, and "V93 [BIN] v votes limit 0x260d pays the credit reads" for the walk vectors.

| vector | asserts |
|---|---|
| prune: two old rows, both pass | `entry::prune` 0x1033c9150 runs at most two passes. Rows 0..3 are all older than due - timeLock: rows 0 and 1 are deleted, `hist_start` 2, then 0604[4] is put and `hist_count` 5. The deletes add no work and no new bytes (reads 3, same RU as with no prune). |
| prune: second pass stops | Row 0 deleted (row 1 is old), pass 2 sees row 2 not old and stops: one delete, `hist_start` 1. |
| prune: exactly at the limit is kept | Row 1 time == due - timeLock: the test is strictly less, no delete, `hist_start` 0. |
| walk retry: endedHeight > f2 | maxVotesPerVoter 1, budget f1 1 f2 5, the listed vote's entry has active byte 3, endedHeight 9: 0x260d is not final; the walk examines 1, releases 1 (0607 and 060e deleted), sets f2 := block height, charges 1 x 7,900 + 1 x 12,600 = 20,500 (`extra_work`), the second `Room::test` passes and the new vote is written. The credit read (3 x 3,700) is paid once. |
| walk retry: endedHeight == f2 | The gate is `endedHeight >= f2`: same result as above. |
| walk retry: endedHeight < f2 | No retry: 0x260d detail 0, reads 3, no writes (this one does not depend on the flag). |

What is NOT asserted (open): whether the walk's own reads are metered at 3,700 (the model charges none), the exact write order inside the walk, and the 0x2603-under-scope-1 retry path. Regenerate with `GEN_PROPOSED=1 cargo test --release --test decision_exec -- --ignored gen_proposed`; `the_proposed_prune_and_walk_vectors_replay` replays the file.
