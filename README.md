# meme-node

An independent validator for the 6529 network, built from scratch. It is an alternative to the official 6529 Validator, whose source isn't public.

**Status:** verify mode works (322/322 checks on the 26 sample mainnet blocks). A TDH v1.4 module passes all 124 embedded vectors. Proposer selection is reproduced for blocks 1 to 9541. Full mode is not started.

## Run it

```sh
cargo run --release -- verify --bls          # all checks, incl. BLS (about a second)
cargo run --release -- verify -v             # every check, one line each
cargo run --release -- verify --json         # machine-readable report
cargo test --release
```

There is no CI workflow on purpose (GitHub Actions isn't paid for here). Run `cargo test --release --locked` and `cargo run --release -- verify --bls` locally before pushing.

Exit code is 0 only if every check passes. Inputs default to `testdata/` (public chain data copied from the spec repo's `spec/data/`); pass `--blocks`, `--api`, `--pubkeys` to point at other data in the same formats.

## Dashboard

```sh
cargo run --release -- dashboard        # then open http://127.0.0.1:6529/
```

A local, read-only page (GET only, bound to 127.0.0.1, no extra dependencies). It shows one square per block, green or red, with a click-through to every check on that block; pass counts per check family; a spec coverage table (done, partial, blocked, todo); and consensus progress (proposer-prediction match rate per hypothesis). Add `--scan`, `--roster`, `--anchor`, `--canonical` (same files as `consensus`) to score the full header scan, and `--port` to change the port. Refresh re-runs every check.

## Design

**Language: Rust.** A validator is a long-running, networked, consensus-critical process, so memory safety, no GC pauses, strong types for byte layouts and one static binary matter. The official validator is also Rust (its symbols are Rust), which makes the binary's function names directly useful as a map when the spec has gaps. The crypto we need is mature in Rust: `blst` (BLS12-381, the same library family the chain's ciphersuite targets), `k256` (secp256k1), `tiny-keccak`. libp2p (gossipsub, Kademlia, QUIC) is a first-class Rust crate for the networking stage. The Python in the spec repo stays the readable reference; this crate is the second, independent implementation that checks it.

**One program, staged modes** (`meme-node <mode>`):

| Mode | What it does | State |
|---|---|---|
| `verify` | Read-only. Recomputes every spec-defined item from raw block bytes and compares it with real data, reporting PASS/FAIL per check. Doubles as a live conformance test of the spec. | works |
| `consensus` | Committees, proposer and backup proposers, FFG finality. Proposer selection is reproduced independently: R = network id, anchor mix, mix of epoch E-2, day-20769 roster. It predicts 9541 of 9541 proposers for rules 1 and 2 (test `proposer_model_reproduces_rules_1_and_2`, fixtures in `testdata/consensus/`), on the canonical chain taken from parent links. From rule 3 (block 9542) the draw changes (roster in force or the voter-window filter): open. Finality is coded from the binary but unverified. | partial |
| `full` | State execution, sync, p2p, proposing and voting. | blocked on spec (MISSING Part 2) |

`tdh` (library module, `tdh::compute`) is a port of `spec/tdh_v1.py`; `cargo test --release --test tdh_vectors` runs the 124 vectors in `testdata/tdh-vectors/`.

Modules (`src/`): `hash` (keccak, tags, Merkle lists), `header`, `body`, `tx` (decode, EIP-712 txId, sender recovery, fees), `votes`, `bls`, `data` (block sources behind a `BlockSource` trait, so later stages can read `.seg` files or the network), `report`, `verify`.

## What verify mode checks

| Family | Check | Spec |
|---|---|---|
| `header.*` | parse; block root equals the API root; slot, rule, parent, proposer, state/body/results roots, body bytes and resource usage equal the API | HANDOFF 3, doc 9.1 |
| `body.*` | wire parse (2 trailing bytes); body root equals header f9 | doc 9.2 |
| `tx.*` | BalanceTransfer decode, EIP-712 txId, secp256k1 sender recovery, fee = bytes x 1.6e12 + RU x 1.6e10 | doc 5, 9.7 |
| `results.root` | results root equals header f10 (or the empty root) | doc 9.4 |
| `key.id` | all 305 validator key ids match their BLS public keys | |
| `vote.format` | every vote item parses (slot, head, source, target, x, participation, 96-byte signature) | doc 9.5 |
| `bls.block_sig`, `bls.randao` | proposer BLS signature over the proposal message and RANDAO reveal, **for all 26 blocks** | |
| `bls.vote_aggregate` | the 2 vote aggregates whose voter order is known to work | |

## Known limits (spec gaps)

- `tx` parses the general SignedTx envelope (optional fields, signature section) but only BalanceTransfer has a typed body and txId. For other ops the signature section is found by scanning [INF], and the layouts of present optional fields are [INF]. Other ops need MISSING Part 2 A.
- Vote aggregates can't be verified in general until the committee order is known (HANDOFF 4.1). The 2 that pass use a voter order that is only a guess.
- No proposer prediction, finality, state root or rule-version handling yet.

Gaps and new findings are written back to `spec/MISSING.md` in `6529-validator-binary`.

## Rules

Static data only. This program never runs the official binaries and never reads the official validator's `keys/`, `signer/`, `secrets/` or `tor/` folders. Chain data is read-only. Commit only public chain data.

## Where the knowledge lives

| Repo | What it holds |
|---|---|
| [`6529-validator-binary`](https://github.com/eduardocruz/6529-validator-binary) | The official validator 0.27.1 binaries we work from. `spec/HANDOFF.md` is what's verified, `spec/MISSING.md` lists what's still needed. `spec/spec6529.py` is the reference implementation, checked by `verify_all.py`. |
| [`6529-tdh-node`](https://github.com/eduardocruz/6529-tdh-node) | Older independent TDH work. Not a base for this repo; the binary's embedded vectors are authoritative. |
| [`6529-client`](https://github.com/eduardocruz/6529-client) | A Rust library and CLI that build and sign chain transfers locally. |
