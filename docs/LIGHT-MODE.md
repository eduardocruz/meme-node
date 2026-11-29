# Meme Watcher, light mode

Status: **written and tested on the loopback harness and the archive, never run on the live network.**
"Meme Watcher" is the read-only product (this mode); "Meme Node" is reserved for the full validator. The
CLI entry is `meme-node watcher` (alias `light`, needs `--features live`); the library API is `meme_node::light`
(`LightNode`, `NodeCfg`), which the `meme-watcher` binary and the tray app wrap.

```
meme-node watcher --data-dir DIR --peers peers.txt [--socks 127.0.0.1:9250] [--status-port 8650]
                  [--count 16] [--checkpoint-every 256] [--state-dir STATE] [--no-gossip]
```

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

MEASUREMENTS_PLACEHOLDER

## What live data is still needed to validate it

1. A first run on the real network (`docs/FOLLOWER.md` section 6, steps 2 to 7) to confirm the `chain-blocks` response
   framing, which has never been captured. The loopback peer implements it as read from the binary.
2. Rosters of the days after 20784 (and the weights that go with them). The bundle ends at the archive; a live run
   skips the vote, proposer and FFG checks of later days until `rosters.txt` is supplied or roster derivation from
   verified state is wired in (`state_predict::derive_roster_next` exists, state is not available live).
3. State roots: a live node has no commit source (executing blocks is a later phase). The state check is exercised on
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
