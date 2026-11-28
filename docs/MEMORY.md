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
- `roots()` streams the `idx` LSM in path order through a recursive trie hash that keeps only the current path (at most 256 frames) resident; it is the same recursion as `state::node_hash`, so the roots are bit-identical. It rehashes all leaves on each call (O(n)); an incremental node cache is the next step for a live-size state.
- `load_snapshot` reads the `6529STATE1` snapshot format straight into the store, `apply_commit` takes the commit-log ops. `meme-node state-store --store DIR` runs the fixture through both stores and compares the roots after every commit (`--disk-only` and `--synthetic N` are the measurement modes below).

Result: on `testdata/state-full` (snapshot 37414 with 9,281 records plus the 826 commits 37415..38240), the app and registration roots of the disk store equal the in-memory ones after the snapshot and after every one of the 826 commits (826/826), the final record sets are equal, and a store reopened after a stop (WAL replay, segments) gives the same roots. The disk store alone ends at 4,606 app and 4,475 registration leaves. Predict outputs are untouched (the store is additive; 826/826 commits and 94,997/94,997 ops still hold).

| Run (release, same VM) | Peak RSS | Disk |
|---|---|---|
| fixture, disk store only (826 commits, 32 MB memtable) | 28 MB (mostly the 19 MB decompressed commit log text) | 11 MB |
| fixture, memory and disk twins, roots compared at every commit | 34 MB | 11 MB |
| synthetic 2,000,000 records (~100 B), memtable 8 MB, cache 8 MB, 4+4 segments, roots of 1.5M + 0.5M leaves | 32 MB | 373 MB |
| same, memtable 64 MB, cache 32 MB | 115 MB | 373 MB |

So the resident set is set by the memtable and cache budgets, not by the state size: a state 200 times the fixture, with roots computed over every leaf, stays at about 32 MB with small budgets. The same 2M records in a `BTreeMap<Vec<u8>, Vec<u8>>` would be roughly 400 MB (an estimate from record and node sizes, not measured), plus the copies `state::roots` makes. Snapshot sync and pruning above are unchanged; the on-disk store is the target of both.
