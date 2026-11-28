# Conformance of the Rust code against the spec vector pack

The spec repo ships machine-readable vectors (`spec/conformance/vectors/*.json`, format in its `conformance/README.md`):
`{name, kind, evidence, input, expected}`; an implementation passes a vector when the function of its `kind` returns every
key of `expected`. This crate runs them with:

```
meme-node conformance [--vectors testdata/conformance-vectors] [--testdata testdata] [--report testdata/conformance-rust.json]
cargo test --test conformance_vectors
```

The vectors are copied (public chain data and spec-derived models only) to `testdata/conformance-vectors/`, so the run needs no
spec checkout. Vectors that read stored state (`state.tree_roots`, `fee.next_base_fee` rule parameters) use `testdata/state-full/`.
The machine-readable result is `testdata/conformance-rust.json`. The runner is `src/conformance.rs`; a kind with no Rust
function is reported as not implemented with the reason and is never counted as a pass.

## Result

883 vectors in 13 files (the spec README says "about 908"; the files present contain 883): **669 pass, 0 fail, 214 not implemented**.
27 of the passes are partial (`tx.op`, see below).

| file | area | vectors | pass | fail | not implemented |
|---|---|---:|---:|---:|---:|
| blocks.json | blocks | 51 | 51 | 0 | 0 |
| body-rules.json | body-rules | 1 | 0 | 0 | 1 |
| committees.json | committees | 25 | 25 | 0 | 0 |
| fee_market.json | fee-market | 231 | 231 | 0 | 0 |
| network.json | network | 32 | 28 | 0 | 4 |
| ops.json | ops | 48 | 0 | 0 | 48 |
| proposer.json | proposer | 106 | 105 | 0 | 1 |
| randao.json | randao | 143 | 142 | 0 | 1 |
| release.json | release | 104 | 0 | 0 | 104 |
| scan.json | state-execution | 22 | 0 | 0 | 22 |
| settlement.json | settlement | 35 | 24 | 0 | 11 |
| state.json | state-root | 7 | 6 | 0 | 1 |
| tx.json | tx | 78 | 57 | 0 | 21 |

Dispatch (kind -> Rust function): `block.roots` (`header::parse_header/block_root`, `body::parse_body/body_root`, `opschema::decode_tx`),
`block.results_root` (`body::results_root`), `tx.transfer` (`tx::tx_id/tx_sender/fee`), `tx.op` (`opschema::decode_tx`, `tx::recover_signer`),
`tx.eip712_type` (`opschema::type_string`), `randao.*` (`randao::anchor_mix`, `header::randao_next_mix`), `proposer.*`
(`proposer::primary`, `proposer::proposer_valid`), `committee.*` (`committees::construct/shuffle`), `state.*` (`state::roots/tree_root`),
`settle.*` (`settle::issuance/split_pool/add_entry/vest_range/make_split`, `predict_settle::bucket_id`), `fee.*`
(`verify_all::next_base_fee` on the params of the embedded rule schedule, `tx::fee`), `net.*` (`follower::ids`, `status`, `blocks`, `frame`).

## Mismatches found

None: every vector whose kind has a Rust implementation passes, including the 226 base-fee vectors (parameters taken from the
embedded schedule, not constants), the 45 real-block root vectors, 141 RANDAO folds and 22 committees. The Rust code needed no
behaviour fix. Small refactors were needed only to make existing logic callable: `tx::recover_signer` (sender recovery of any op,
not only transfers), `follower::ids::chain_activation_id` and `tdh_network_id_of` (the vectors carry the 32-byte activation id and
an arbitrary chain id), and `pub` on `verify_all::{next_base_fee, fee_res, params_at}` and `predict_settle::bucket_id`.

Vectors that look wrong versus the spec text: none seen.

## Not implemented (no Rust function; not faked)

| kind (count) | why |
|---|---|
| `release.*` (104; 15 kinds: digest, envelope, verify, address, chain_floor, version_cmp, channel, may_install, may_go_back, assess, go_back_blocked, version_number, install_pick, backup_duty, checkpoint_line) | no signed release list / version policy code in the crate |
| `op.exec_model` (48) | no op-handler execution model in Rust (only wire decode, txId, EIP-712 type strings); the vectors are model text |
| `scan.bindings_call` (11), `scan.pace` (10) | the 010d binding scan and roster scan pace exist only inside state prediction (`predict_sys::bind_scan/scan_pass`), not as budgeted functions |
| `settle.price_slot` (6), `settle.pay_out_entry` (4) | table-A prices are loose constants in `settle.rs`; no SettleRules table A/B lookup by offset, no delivery-mode charge |
| `tx.op` with `op_check` or `sig_list` expected (21) | op validity check and signature-list admission are not implemented |
| `net.votes_page` (3) | no `votes_answer` paging function (the follower never serves votes) |
| `net.peer_id` (1) | no PeerId derivation in the default build (libp2p is behind the `live` feature) |
| `replay.cmd` (6, one per file in body-rules, proposer, randao, scan, settlement, state) | run spec Python tools and grep output; the Rust counterparts are the `verify-all`, `state-replay`, `settle-check` modes, not vector-addressable |

## Partial passes

`tx.op` (27 vectors with null `op_check` and `sig_list`): txId, signer and byte length are compared; the two null fields
are not checked because Rust has no implementation of them, so these passes say nothing about admission or op validity.
