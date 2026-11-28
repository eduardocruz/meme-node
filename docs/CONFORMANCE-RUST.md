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

883 vectors in 13 files (the spec README says "about 908"; the files present contain 883): **877 pass (25 of them partial), 0 fail, 6 not implemented** (only `replay.cmd` remains).
The 25 partial passes are all `op.exec_model` (see below); every other pass compares every key of `expected`.

| file | area | vectors | pass | fail | not implemented |
|---|---|---:|---:|---:|---:|
| blocks.json | blocks | 51 | 51 | 0 | 0 |
| body-rules.json | body-rules | 1 | 0 | 0 | 1 |
| committees.json | committees | 25 | 25 | 0 | 0 |
| fee_market.json | fee-market | 231 | 231 | 0 | 0 |
| network.json | network | 32 | 32 | 0 | 0 |
| ops.json | ops | 48 | 48 | 0 | 0 |
| proposer.json | proposer | 106 | 105 | 0 | 1 |
| randao.json | randao | 143 | 142 | 0 | 1 |
| release.json | release | 104 | 104 | 0 | 0 |
| scan.json | state-execution | 22 | 21 | 0 | 1 |
| settlement.json | settlement | 35 | 34 | 0 | 1 |
| state.json | state-root | 7 | 6 | 0 | 1 |
| tx.json | tx | 78 | 78 | 0 | 0 |

Dispatch (kind -> Rust function): `block.roots` (`header::parse_header/block_root`, `body::parse_body/body_root`, `opschema::decode_tx`),
`block.results_root` (`body::results_root`), `tx.transfer` (`tx::tx_id/tx_sender/fee`), `tx.op` (`opschema::decode_tx`, `tx::recover_signer`),
`tx.eip712_type` (`opschema::type_string`), `randao.*` (`randao::anchor_mix`, `header::randao_next_mix`), `proposer.*`
(`proposer::primary`, `proposer::proposer_valid`), `committee.*` (`committees::construct/shuffle`), `state.*` (`state::roots/tree_root`),
`settle.*` (`settle::issuance/split_pool/add_entry/vest_range/make_split`, `predict_settle::bucket_id`), `fee.*`
(`verify_all::next_base_fee` on the params of the embedded rule schedule, `tx::fee`), `net.*` (`follower::ids`, `status`, `blocks`, `frame`, `votes::votes_page`),
`release.*` (`release::*`: envelope, digest, ECDSA verify with `normalize_s`, semver, channel, install / go-back gates, assess, install pick, backup duty, checkpoint line),
`scan.*` (`scan::bs_call`, `scan::scan_n`), `settle.price_slot` / `settle.pay_out_entry` (`settle_price::*`), `tx.op` `sig_list` / `op_check` (`opcheck::check_signature_list`, `opcheck::check_op`).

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
| `replay.cmd` (6, one per file in body-rules, proposer, randao, scan, settlement, state) | run spec Python tools and grep output; the Rust counterparts are the `verify-all`, `state-replay`, `settle-check` modes, not vector-addressable |

## Implemented in the latest round

- `op.exec_model` (48) through `src/exec` (`check_op`, `base_op_work`, `apply`; same dispatch as `tests/ops_exec.rs`). Per vector: decode the tx, recover the signer, run `Op::check` and compare code and detail when the vector expects a check reject (23 full passes), compare the base-work table where the vector gives `work`, and where the vector expects `Ok` run the handler on an empty store and require status Ok plus the model's write tags. 23 vectors pass in full. The other 25 are reported as **partial**: their verdict (state codes `0x2xxx` such as ADDRESS_BOUND / HANDLE_TAKEN / DELEGATION_ABSENT, `see OPS-HANDLERS...` notes, the two policy/shared-create shape notes, or an `Ok` that needs existing records) depends on a pre-state the vector describes only in words. For those, `Op::check` acceptance and base work are compared, the handler outcome is not; `tests/ops_exec.rs` covers them with hand-built stores.
- `net.peer_id` (1): `conformance::ed25519_peer_id` builds the identity-multihash PeerId directly (protobuf `PublicKey{Ed25519, key}` = `08 01 12 20 <32 bytes>`, identity multihash `00 24`, base58btc) with no libp2p, so the default build stays socket-free.

## Implemented in an earlier round

- `release.*` (104 vectors, 15 kinds) in `src/release.rs`, from RELEASES.md and `tools/release_list.py`. The ECDSA check uses `k256` (`normalize_s`, then prehash verify). Error wording of the envelope and the signature file is compared exactly.
- `scan.bindings_call` (11) and `scan.pace` (10) in `src/scan.rs`: the budgeted 010d `bs_call` loop and the roster `scan_n`. `predict_sys::bind_scan` / `scan_pass` still take the per-block pace as an input (the real puts); they were not rewired to these functions.
- `settle.price_slot` (6) and `settle.pay_out_entry` (4) in `src/settle_price.rs` (tables A and B, offsets 0xe0..0x190, delivery mode 1 / 2). The loose constants in `settle.rs` are unchanged.
- `tx.op` `sig_list` and `op_check` (21 vectors with a non-null `op_check`, plus the 27 null ones, which are now actually checked) in `src/opcheck.rs`: `check_signature_list` and `Op::check` for every op the spec models (`0x101-0x10f`, `0x110`, `0x120/121`, `0x201`, `0x301`, `0x303`, `0x701`, `0x901-0x905`); an op with no model returns code `0xffff`. The Rules subset is the vectors' (`op_vectors.py` `VR`).
- `net.votes_page` (3) as `votes::votes_page`.
- Runner fix: `compare` used to skip an `error` key holding a string (only `error: true` was checked), which would have passed any wrong message; a string is now compared exactly (affects `release.envelope`).

Vectors that contradict the spec text: none seen. Caveats carried from the spec, not from the vectors: the `ids::category_id` tag, the Ed25519 point test in `check_grant`, the item index of the 0x902 sum error and the Windows message placeholder order are [INF] in the spec and are followed as written there.
