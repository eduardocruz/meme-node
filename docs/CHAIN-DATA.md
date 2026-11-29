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
