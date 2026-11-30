# Chain data

This repository holds code, docs and the small fixtures the default `cargo test` needs (the conformance vectors, the genesis files,
a 70 KB sample of mainnet blocks, the state fixtures under `testdata/state-full`). The large public chain data (the archive of all
stored blocks, `bodies-all/*.txt.gz`, header scans, randao mixes, exports) is **not** stored here. It lives in the spec repo
(`eduardocruz/6529-validator-binary`, folder `spec/data`).

Tests that need the archive skip with a message when it is absent, and run when it is present:

```
git clone https://github.com/eduardocruz/6529-validator-binary
export MEME_DATA=$PWD/6529-validator-binary/spec/data   # tests and commands that take a data folder read this
scripts/link_chain_data.sh                              # symlinks bodies-all and randao-mixes-all.txt into testdata/archive/
cargo test --release
```

`verify-all`, `execute`, `follow` and the replay commands take the same folder with `--data` (see README.md and docs/EXECUTOR.md).
`testdata/consensus/headers-parents-9542.txt` (the header scan used by one conformance test) is not in the spec repo under that name and
is not shipped; that test skips.

## Mac chain exports (branch `data/chain-exports`)

That branch holds only the files an export adds, over an old `main`. To build a `MEME_DATA` folder: take `spec/data` of the spec repo's `main` and copy the export's new files over it (bodies chunks and header files are cumulative supersets, `data::body_chunk_files` keeps the highest range; `*.runN-<date>.json` names are new files and never collide). Do not pass the whole branch checkout to `tools/ingest_export.py`: its older copies of main files show up as file conflicts. Run 5 (b16c0eb, blocks to 43875, commits to 43859): fed alone to `ingest_export.py --dry-run --fast` over a clean main it is CLEAN (294 new records, 0 conflicts, 15 PASS, 1 SKIP). The Mac's 4 "file-name conflicts" are `cycle-20785`, `cycle-20786`, `cycle-20787` and `roster-current-20787`: the live node serves later snapshots under the committed names (20785 lost `first_unix`, 20786 went CERTIFIED/FINAL, 20787 gained 12 signers and 1 key, the roster differs only in `as_of`); the exporter renames them to `.run5-20261130.json`. See `docs/IDENTITY-IMPORT.md` for the rule-6 state log.
