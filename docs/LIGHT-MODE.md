# Meme Watcher, light mode

Status: **written and tested on the loopback harness and the archive, never run on the live network.**
"Meme Watcher" is the read-only product (this mode); "Meme Node" is reserved for the full validator. The
product entry is `meme-watcher run` (below); the development CLI entry is `meme-node watcher` (alias `light`, needs `--features live`); the library API is `meme_node::light`
(`LightNode`, `NodeCfg`), which the `meme-watcher` binary and the tray app wrap.

```
meme-node watcher --data-dir DIR --peers peers.txt [--socks 127.0.0.1:9250] [--status-port 8650]
                  [--count 16] [--checkpoint-every 256] [--state-dir STATE] [--no-gossip]
```

`meme-watcher run` (what the menu-bar app and the service units start) turns light mode on whenever it starts the follower (`--socks` and
`--peers`, or `MEME_WATCHER_SOCKS`, `MEME_WATCHER_PEERS`, `<home>/peers.txt`; build with `--features live`). Everything lives under
`<home>/follower/light/`. `GET http://127.0.0.1:6540/api/status` then carries, next to `state`, `version` and the update fields:

| field | meaning |
|---|---|
| `verified_height` | tip height: every block up to it passed the hard checks, in chain order |
| `finalized_height` | height of the block the FFG tracker finalized (0 until the first finalization) |
| `head_height` | height of the fork-choice head among the blocks held (never below `verified_height`) |
| `head_slot`, `peer_head_slot` | slot of our tip, and the head slot announced by the peer in `chain-status` (field E, a slot: slots have gaps, the archive ends at height 39199 = slot 43144) |
| `state` | `synced` when the tip is within 4 slots of `peer_head_slot`, else `following`; `starting`, `error`, `offline` as before |
| `light` | the full verifier report (per-check pass/fail/skip, failures, RSS, rate) |

(`src/watcher_status.rs`; the tray parser `src/watcher_tray.rs` reads the first three and `state`.)

All the rules of `docs/FOLLOWER.md` apply unchanged: passive only (it never publishes, votes, signs, relays or serves;
`policy.rs` still gates every network action), a fresh throwaway libp2p key, its own Tor, nothing of the official
validator touched, addresses redacted in every log. The only addition is a status endpoint bound to `127.0.0.1`
that serves one JSON document (off unless `--status-port` is given).

## What it does

It pulls blocks with `chain-blocks` range requests (from height 0 on a fresh data dir, then continuing from the tip) and
receives the `chain-block` gossip topic (every message still reported Ignore, nothing is forwarded). Every block is
handed to the verifier the moment it arrives, in chain order. A gossip block that is not the next block is checked on
its own and given to fork choice as a side block (parent known) or counted as ahead (left to the range request).

Checks per block (`src/light/verifier.rs`); each ends Pass, Fail or Skip, all three counted per check:

| check | what is verified | on failure |
|---|---|---|
| `header` | network id; at height 0 the block root gives the mainnet chain tag `4b67ba7b8c3e6971` | block refused |
| `body_root` | body parses, body root equals the header's | block refused |
| `results_root` | empty block has the empty results root; blocks with transactions are a counted Skip (needs execution) | refused / skip |
| `parent` | parent is the tip, height + 1, slot increases, section-1 context (slot, ms, epoch, day, rule, parent) equals the header | block refused |
| `rule` | header rule equals the rule schedule at the slot | counted, kept |
| `proposal_sig`, `randao` | BLS proposal signature and RANDAO reveal of the proposer key (Skip when the key is unknown) | block refused |
| `grants` | section-4 key grants: wallet signature and per-key PoP; rejoin signature. A verified grant adds its keys | counted, kept |
| `proposer` | proposer draw: primary or rank-1 backup (`proposer_valid`), per-day weights, voter window E-7..E-4 | counted, kept |
| `votes_struct` | the `Votes::apply` rules (window, checkpoints, counts, repeats) | counted, kept |
| `votes_bls` | each vote aggregate verified against the committee of its day roster and the RANDAO mix | counted, kept |
| `ffg` | FFG tracker step (justified, finalized, bits) and its monotonic invariants | counted, kept |
| `forkchoice` | LMD-GHOST store: block inserted, votes admitted, head | counted, kept |
| `beside` | TxHistory and TdhCycleAcc accumulators extended per block | counted, kept |
| `state_root` | with `--state-dir` (verified snapshot plus commit log): snapshot commitment equals the header state root at its height, then every commit's recomputed root equals the header's | counted; Skip without state |

A refused block does not advance the chain; it is logged (`light: FAIL block N check C: reason`,
`REFUSED`), kept in `light/rejected/` (capped at 100 files) and the follower keeps going (it asks again on the next
poll). A soft failure is counted, logged and kept (its inputs, rosters and weights, are reference data that may be
incomplete). Nothing is dropped silently: Skips are counted too, with their reason in the block report.

Reference data (`src/light/refdata.rs`) is bundled from `testdata/` (validator key list, per-day roster key lists for
days 20770-20784, the key registry, account weights, release schedule, anchor). Days past the bundle need
`<data-dir>/light/rosters.txt` (same format as `testdata/consensus/day-rosters.txt`) and `pubkeys.txt`; without them
the vote, proposer and FFG checks of those days are counted Skips, never Passes.

## Persistence and resume

`<data-dir>/light/`: `headers.log` (every accepted signed header, about 0.5 KB, kept forever), `recent/` (full blocks;
bodies below `finalized height - 64` are deleted), `rejected/`, `checkpoint.json` (written atomically every
`--checkpoint-every` accepted blocks, on status ticks and at shutdown), `status.json`, `state/` (the `DiskState`
store of the state check). The checkpoint holds the RANDAO epoch mixes, voter sets, key grants, the FFG tracker, the
fork-choice window and recent votes, the Beside accumulators (the "keep headers and Beside accumulators" rule of
`docs/MEMORY.md`), counters and the last failures. A restart loads it, rebuilds the fork-choice store at the saved
finalized checkpoint and continues at tip + 1; tested (`tests/light_replay.rs`, `tests/follow_loopback.rs`).
A reorg of already stored blocks is not handled: the next range answer will not link, the follower logs it and drops
the peer after three failures (loud, not silent).

## Bounded memory

Every in-memory structure is bounded by epochs or windows, not by chain length: RANDAO mixes (24 epochs), voter sets
(12 epochs), committees (6 epochs), day rosters (4 days), FFG tally and checkpoint-root table (pruned to `Y - 8`
epochs; `FfgTracker::prune_chain`), the fork-choice store (it has no pruning of its own: it is rebuilt at the finalized
checkpoint when its window passes 640 blocks, and if finality stalls it is re-anchored half a window back and the block
reports a Skip), vote dedupe (48 slots), the failure ring (64), the decompressed public-key cache (one entry per key).
Grants are kept (they are rare). State lives in `DiskState` (disk LSM, incremental trie-root cache, budgets set in
`state_check.rs`: 8 MB memtable, 8 MB cache, 8 MB trie cache).

## Measurements

Machine: 4 vCPU Intel Xeon 2.1 GHz, 16 GB, Linux, release build, **shared with other builds** (load average 12 to 15), so
the speeds are conservative. RSS from `/proc/self/status` (`VmHWM` peak, `VmRSS` current).

### Long replay of the archive (the same code path)

All 39,200 archived canonical blocks (heights 0..39199, 69 MB of bodies as gossip messages), 2026-11-29, release build.

| Run | Peak RSS | Wall | Result |
|---|---|---|---|
| `meme-node light-replay` in process, with the state check on (`--state-dir spec/data/state-full`: snapshot 37414 loaded into `DiskState`, 827 state roots recomputed) | **48.3 MB** (49,472 kB `VmHWM`) | 275 s, 142 blocks/s | 39,200 accepted, 0 refused, 0 failures; `state_root` 827 pass, 0 fail, 38,373 skip (no state below the snapshot or above the last commit) |
| `meme-node watcher` (the follower's real libp2p client, request-response, framing, gossip off) against `examples/loopback_archive_peer` on 127.0.0.1 (own process, mock SOCKS5 proxy), 64 blocks per request | **22 MB** (22,368 kB at the last status flush; the status line shows 16 MB at 4.5k blocks and 21 MB from 34k blocks on) | 306 s, 128 blocks/s | 39,200 accepted, 0 refused, 0 failures, `verified_height` 39199, `finalized_height` 38785, `head_height` 39199 |

Both are far under the 500 MB budget (about a tenth). The resident set grows slowly with chain length, about 0.2 MB per 1,000 blocks (kept
grants, the key cache), not with state size: state is on disk. On disk the watcher keeps about 69 MB after the full replay (`headers.log` at
about 0.5 KB per block, the recent window of bodies, the checkpoint, the `DiskState`). What does not carry over to the live chain: the archive has
no transactions in its range beyond the counted skips, and the live state is far larger than the 9,000-leaf snapshot; the state check runs
only where a snapshot and commit log exist (see below), so the live figure is the second row without state, which is the measured one for
the follower plus verifier. `docs/MEMORY.md` has the numbers for the state store itself (2M synthetic records stay near 32 to 40 MB).

`meme-watcher run` against the same loopback peer (2 s catch-up pace, 16 blocks per request) reported `verified_height` 239 after 50 s, with
the `light` object and the three heights present in `/api/status` and parsed by `meme-watcher status` and the tray parser.


## What live data is still needed to validate it

1. A first run on the real network (`docs/FOLLOWER.md` section 6, steps 2 to 7) to confirm the `chain-blocks` response
   framing, which has never been captured. The loopback peer implements it as read from the binary.
2. Rosters of the days after 20784 (and the weights that go with them). The bundle ends at the archive; a live run
   skips the vote, proposer and FFG checks of later days until `rosters.txt` is supplied or roster derivation from
   verified state is wired in (`state_predict::derive_roster_next` exists, state is not available live).
3. State roots: a live node has no commit source (the light verifier, unlike `docs/EXECUTOR.md`'s `execute`, does not execute blocks; the executor needs
   a snapshot of the live height, which no live peer serves yet, and borrows two TDH-derived inputs from the commit log) (executing blocks is a later phase). The state check is exercised on
   the archive snapshot and commit log only. Blocks with transactions have no results-root check until execution exists.
4. Reorg and fork behaviour on the live chain (the archive has only the canonical chain plus 147 stored fork blocks;
   boost, ties and marks never occur in it).
5. Real gossip timing: whether a non-forwarding subscriber stays in the mesh long enough to receive blocks, and the
   status poll answers of live peers (fields A, C, F of Status are unknown).

## Files

`src/light/{refdata,verifier,state_check,persist,node,status,archive}.rs`, run integration in
`src/follower/live/run.rs` (`Config.light`), CLI in `src/main.rs` (`watcher`, `light-replay`), loopback peer
`examples/loopback_archive_peer.rs`, tests `tests/light_replay.rs` and `light_mode_follows_verifies_and_resumes` in
`tests/follow_loopback.rs`.
