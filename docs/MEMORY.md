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
