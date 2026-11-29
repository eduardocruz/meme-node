# Memory footprint (peak RSS)

Measured 2026-11-28 on a 4-vCPU Intel Xeon @ 2.10 GHz Linux VM with 16 GB RAM, no swap, release build, via Python `resource.getrusage(RUSAGE_CHILDREN).ru_maxrss` (`/usr/bin/time` is not installed). Data: `spec/data` of the spec repo (39,347 stored blocks, 106.6 MB of body JSON, about 37 MB gzipped; state fixtures from `state-full`, 1.5 MB state-live, 1.5 MB commit log).

| Command | Peak RSS | Wall |
|---|---|---|
| `verify-all --data spec/data --threads 4` | 444 MB | 268 s |
| `verify-all --data spec/data --threads 1` | 443 MB | 501 s |
| `bls-sweep` (all 10 body chunks, `--threads 4`) | 42 MB | 79 s |
| `state-predict` (3 body chunks 35000-39199) | 69 MB | 1.7 s |

The `verify-all` report is unchanged: 38 checks, 33 PASS, 1 PARTIAL (T4), 4 without Rust code. No code change was made: the peak is already under 1 GB, and the thread count barely matters (workers share the read-only corpus).

## What drives the peak

1. `verify_all::load_corpus` keeps every block in memory for the whole run: header bytes, body bytes (about 53 MB decoded from the 106 MB hex text), plus the parsed `Header`/`Body` structures and root strings. This is the bulk of the 444 MB. The decompressed text of one 5,000-block chunk (about 12 MB) is transient.
2. Day rosters, committee shuffles and vote aggregates in the C and S checks: tens of MB.
3. State: the snapshot at height 37414 is about 9,000 trie leaves, and replay holds the full map plus commits. A few MB at this size.
4. `bls-sweep` and `state-predict` read one chunk at a time and stay under 100 MB.

These numbers are for an archive of 39k blocks and a tiny state. They do not extrapolate to a live node: the body history grows linearly (about 2.7 KB per block here) and the real state (all accounts, TDH, tx history) is far larger than this fixture.

## Staying under 4 GB on a real node

- Disk-backed state: keep the state trie in an on-disk key-value store (LMDB/RocksDB style) with a small cache, instead of in-memory maps. Only the working set of the current block is resident.
- Snapshot sync: start from a verified snapshot (as with `state-snapshot-37414`) plus the commit log, rather than replaying from genesis. The header chain is authenticated by the state root and block signatures.
- Pruning: drop bodies once their effects are committed and finalized; keep headers (about 0.5 KB each) and the Beside accumulators. Bodies can be streamed from disk for audits instead of held in a `Vec<Blk>`.
- The one cheap in-process win, if ever needed for `verify-all`: do not retain `body` bytes after `parsed` and the body root are computed, or stream chunk by chunk per check. Not done, since 444 MB is already well within budget.

## Disk-backed state store (implemented)

`src/statestore.rs` defines the `StateStore` trait (get, ordered range and prefix scan, `apply_commit`, `load_snapshot`, the two trie `roots`) and `MemState`, the existing in-memory `BTreeMap` model (`state::roots`) behind it. `src/diskstate.rs` is the disk-backed implementation, with no new dependency:

- Two small LSMs: `data` (key -> value) and `idx` (tree byte, StatePath -> K(value)), each a memtable plus immutable sorted segment files with a sparse index (one entry per 32 records; a lookup reads one block). Segments are merged into one once an LSM has more than 4.
- A byte-bounded LRU read cache, and a write-ahead log of commits (checksummed, a torn tail is dropped on open). A checkpoint flushes the memtables, publishes `META` atomically and empties the WAL.
- `roots()` streams the `idx` LSM in path order through a recursive trie hash that keeps only the current path (at most 256 frames) resident; it is the same recursion as `state::node_hash`, so the roots are bit-identical. Without the cache of the next section it rehashes all leaves on each call (O(n)).
- `load_snapshot` reads the `6529STATE1` snapshot format straight into the store, `apply_commit` takes the commit-log ops. `meme-node state-store --store DIR` runs the fixture through both stores and compares the roots after every commit (`--disk-only` and `--synthetic N` are the measurement modes below).

Result: on `testdata/state-full` (snapshot 37414 with 9,281 records plus the 826 commits 37415..38240), the app and registration roots of the disk store equal the in-memory ones after the snapshot and after every one of the 826 commits (826/826), the final record sets are equal, and a store reopened after a stop (WAL replay, segments) gives the same roots. The disk store alone ends at 4,606 app and 4,475 registration leaves. Predict outputs are untouched (the store is additive; 826/826 commits and 94,997/94,997 ops still hold).

| Run (release, same VM) | Peak RSS | Disk |
|---|---|---|
| fixture, disk store only (826 commits, 32 MB memtable) | 28 MB (mostly the 19 MB decompressed commit log text) | 11 MB |
| fixture, memory and disk twins, roots compared at every commit | 34 MB | 11 MB |
| synthetic 2,000,000 records (~100 B), memtable 8 MB, cache 8 MB, 4+4 segments, roots of 1.5M + 0.5M leaves | 32 MB | 373 MB |
| same, memtable 64 MB, cache 32 MB | 115 MB | 373 MB |

So the resident set is set by the memtable and cache budgets, not by the state size: a state 200 times the fixture, with roots computed over every leaf, stays at about 32 MB with small budgets. The same 2M records in a `BTreeMap<Vec<u8>, Vec<u8>>` would be roughly 400 MB (an estimate from record and node sizes, not measured), plus the copies `state::roots` makes. Snapshot sync and pruning above are unchanged; the on-disk store is the target of both.

## Incremental roots (trie-hash cache)

`src/triecache.rs` makes `DiskState::roots()` incremental. It caches the hash and leaf count of inner trie nodes (sub-tries with two or more leaves), keyed by (tree, depth, path prefix). The root is still computed by the same streaming recursion as `statestore::stream_root` (the trie has no path compression: a sub-trie with one leaf is that leaf's hash, whatever its depth), but at every node the walk first looks in the cache and, on a hit, skips the whole prefix range with one seek on the `idx` LSM instead of reading and hashing its leaves. `apply_commit` (and WAL replay) removes the cached nodes on the root path of every written path, one table lookup per depth, so after a commit only the touched paths, and the ranges of their uncached siblings, are read again. The result is bit-identical to `stream_root` and `state::tree_root`; the cache only changes how much is recomputed.

Memory is bounded by `DiskCfg::trie_cache_bytes` (CLI `--trie-cache`, default 16 MiB, 0 = off). Each entry is accounted at 160 bytes (80-byte table slot, control byte, power-of-two slack). When full, the deepest entries are evicted first (shallow nodes cover the most leaves) and nodes deeper than the last eviction depth are not inserted until invalidation frees half the budget; tables are shrunk after evictions. An evicted node is recomputed from the leaves on the next call, which also repopulates the cache, so there is no spill file: the leaves in the `idx` LSM are the spill. Reopen starts with an empty cache (the first root is a full pass, like before), and `load_snapshot` clears it.

Tests (`cargo test --release`): the cached roots equal the in-memory roots after the snapshot and after each of the 826 commits for budgets 0, 40 entries, 16 KiB and 16 MiB, and equal `stream_root` over every leaf on a sample of commits (every 32nd, and the last); random insert/update/delete/no-op commits over both tries against `MemState` and `stream_root` for five budgets with reopen (WAL replay) in the middle; and `cached_root` on raw leaf sets with long shared prefixes and tiny budgets. The pre-existing 826-commit, reopen and torn-WAL tests run with the cache on.

Measured on the same VM (release; "before" is `--trie-cache 0`, which is the previous behaviour; roots identical in every run):

| Run | Before | After |
|---|---|---|
| fixture, disk only, roots after every one of the 826 commits (app 4,606 + reg 4,475 leaves) | 30.1 ms per root, 24.8 s total, 28.9 MB peak RSS | 3.7 ms per root, 3.1 s total, 30.4 MB peak RSS (13k entries, 2.1 MB accounted) |
| synthetic 2M records, 8 MB memtable and cache, root after each of 5 commits of 1,000 ops | 5,858 ms per root, 35 MB peak RSS | 283 ms with an 8 MB trie cache (40 MB peak RSS); 112 ms with 32 MB (74 MB); 1,545 ms with 1 MB (35 MB) |
| synthetic 2M, first (cold) root | 6.1 s | 5.3 to 6.9 s (a full pass that also fills the cache) |

So a root after a commit costs about the touched paths times the depth, plus rereading the uncached part below the deepest cached ancestors; a bigger budget caches deeper levels and shrinks that part. Peak RSS grows by roughly the budget (the 8 MB budget added about 5 MB at the peak, the 32 MB budget about 39 MB). On the 2M run 1,000 changed keys per commit is a large write set (every leaf block is touched), so the per-root figure is a conservative one for commits of tens of keys.

## Meme Watcher light mode (long replay of the archive)

2026-11-29, same VM, release build. The full archive (39,200 canonical blocks) goes through the light-mode verifier (`src/light/`, docs/LIGHT-MODE.md): header, body root, signatures, proposer, votes (BLS aggregates), FFG, fork choice, Beside accumulators, and the state-root check on `DiskState` with the incremental trie cache.

| Run | Peak RSS | Wall |
|---|---|---|
| `meme-node light-replay --data spec/data --state-dir spec/data/state-full` (in process, state check on) | 56.4 MB (`VmHWM` 56,440 kB; with rosters derived from the chain fed, fork-choice check at 0 failures) | 333 s (118 blocks/s) |
| same, no `--state-dir` | 56.3 MB | 295 s (133 blocks/s) |
| `meme-node watcher` through the live libp2p client against `examples/loopback_archive_peer` (127.0.0.1), no state check (measured before rosters were fed) | 22 MB | 306 s (128 blocks/s) |

Budget for the product is 500 MB; measured is about a ninth of it (56 MB). Memory is bounded by windows (RANDAO mixes, voter sets, committees, fork-choice window, FFG tally), not by chain length; the slow growth (36 MB at 5k blocks to 44 MB at 35k in the first run) is the kept key grants and the key cache. Per-block bodies are not retained: `light/recent/` keeps those within 64 blocks of the finalized height, `headers.log` keeps about 0.5 KB per block.
