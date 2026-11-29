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

1007 vectors in 17 files (+ spec PR 97 fee_payout.json, 15 vectors; was 992 in 16): **1007 pass (25 of them partial), 0 fail, 0 not implemented**.
The 25 partial passes are all `op.exec_model` (see below); every other pass compares every key of `expected`.

| file | area | vectors | pass | fail | not implemented |
|---|---|---:|---:|---:|---:|
| blocks.json | blocks | 51 | 51 | 0 | 0 |
| body-rules.json | body-rules | 1 | 1 | 0 | 0 |
| claim.json | claim | 13 | 13 | 0 | 0 |
| committees.json | committees | 25 | 25 | 0 | 0 |
| derived.json | derived-ids | 71 | 71 | 0 | 0 |
| fee_market.json | fee-market | 231 | 231 | 0 | 0 |
| network.json | network | 32 | 32 | 0 | 0 |
| ops.json | ops | 48 | 48 | 0 | 0 |
| proposer.json | proposer | 106 | 106 | 0 | 0 |
| queue.json | queue | 25 | 25 | 0 | 0 |
| randao.json | randao | 143 | 143 | 0 | 0 |
| release.json | release | 104 | 104 | 0 | 0 |
| scan.json | state-execution | 22 | 22 | 0 | 0 |
| settlement.json | settlement | 35 | 35 | 0 | 0 |
| state.json | state-root | 7 | 7 | 0 | 0 |
| tx.json | tx | 78 | 78 | 0 | 0 |

Dispatch (kind -> Rust function): `block.roots` (`header::parse_header/block_root`, `body::parse_body/body_root`, `opschema::decode_tx`),
`block.results_root` (`body::results_root`), `tx.transfer` (`tx::tx_id/tx_sender/fee`), `tx.op` (`opschema::decode_tx`, `tx::recover_signer`),
`tx.eip712_type` (`opschema::type_string`), `randao.*` (`randao::anchor_mix`, `header::randao_next_mix`), `proposer.*`
(`proposer::primary`, `proposer::proposer_valid`), `committee.*` (`committees::construct/shuffle`), `state.*` (`state::roots/tree_root`),
`settle.*` (`settle::issuance/split_pool/add_entry/vest_range/make_split`, `predict_settle::bucket_id`), `fee.*`
(`verify_all::next_base_fee` on the params of the embedded rule schedule, `tx::fee`), `net.*` (`follower::ids`, `status`, `blocks`, `frame`, `votes::votes_page`),
`release.*` (`release::*`: envelope, digest, ECDSA verify with `normalize_s`, semver, channel, install / go-back gates, assess, install pick, backup duty, checkpoint line),
`scan.*` (`scan::bs_call`, `scan::scan_n`), `replay.cmd` (`replay::run`, see above), `settle.price_slot` / `settle.pay_out_entry` (`settle_price::*`), `tx.op` `sig_list` / `op_check` (`opcheck::check_signature_list`, `opcheck::check_op`).

## Mismatches found

None: every vector whose kind has a Rust implementation passes, including the 226 base-fee vectors (parameters taken from the
embedded schedule, not constants), the 45 real-block root vectors, 141 RANDAO folds and 22 committees. The Rust code needed no
behaviour fix. Small refactors were needed only to make existing logic callable: `tx::recover_signer` (sender recovery of any op,
not only transfers), `follower::ids::chain_activation_id` and `tdh_network_id_of` (the vectors carry the 32-byte activation id and
an arbitrary chain id), and `pub` on `verify_all::{next_base_fee, fee_res, params_at}` and `predict_settle::bucket_id`.

Vectors that look wrong versus the spec text: none seen.

## Not implemented (no Rust function; not faked)

None. The kinds that were open are done below; the runner still reports any kind without a Rust function as not implemented
and the test asserts that count is 0.

## `replay.cmd` (6 vectors), ported in `src/replay.rs`

A `replay.cmd` vector runs a spec Python tool and requires its exit code, substrings of its stdout and the absence of others
(`conformance/run.py` `run_replay`). Each tool is ported to Rust (no process is started, no Python); `replay::run` maps the tool
name in `cmd` to the port, the port recomputes the result from public data under `testdata/` and prints the lines the vector greps for,
and `conformance::k_replay` applies the same three checks to that text. The outputs of the ports were compared line by line with the
Python tools' own output (proposer, section 4, settlement; the others print the same numbers the vectors name).

| vector (file) | tool | Rust port | what is recomputed |
|---|---|---|---|
| state root of height 37846 (state) | `state_root_37846.py` | `replay::state_root_37846` over `state::verify_dir` | both state tries, TxHistory / TdhCycleAcc accumulators, schedule root and the 18-word commitment of `testdata/state-full` equal header f8 |
| 0c13 slot byte, 010d / 0c16 scan replay (scan) | `binding_scan.py` | `replay::binding_scan` over `scan::bs_call`, `scan::scan_n` | all of `main()`: 342/342 0c13 slot bytes against 0c14, record size 92, the 010d record replayed block by block 37874..37882 against the log, the full-budget run, the roster scan pace 1,1,1,1,17,100,100,74 |
| check_body 0x15 (body-rules) | `section4_apply_check.py` | `replay::section4_apply_check` | every stored body (39,347 incl. forks): counts of kind-1 / kind-2 section-2 items and section 4; no block has section 4 with a kind-1 item |
| randao anchor -> stored mix of epoch 2647 (randao) | `state_root_verify.py anchor-mix` | `replay::anchor_mix` | the genesis anchor folded over every canonical reveal up to epoch 2647 equals the stored `0c11` mix |
| proposer of every block of days 20770-20785 (proposer) | `proposer_replay.py` | `replay::proposer_replay` | the whole tool: rosters of every day replayed from the genesis roster file with their `first` / `active` flags and roster roots (TDH weights, lease removal at 22:00, grants and rejoins from section 4, vote credit and committees from section 3), the voter pools, the draw (rules 1-2 whole roster, rule 3+ voter pool, roster-slot mode, backup from rule 4) for each canonical block: 38,582 primary + 617 backup, 0 miss; and the 147 non-canonical stored blocks (90 pass, as in the Python tool) |
| settlement walk 37874..37886 (settlement) | `settlement_check.py` | `replay::settlement_check` over `settle::check`, `settle::walk_steps`, `settle::walk_bounds` | every check of the Python tool (per-key amounts, 0916 / 0920 / 0901 / 0902 / 0910 writes, account removal, retire, tombstones, 0914 key counts, claims ledger) plus the walk stop of each of the 13 blocks (13 / 13 against the 0910 cursor) and the work-limit bound `max(before)+1 <= L <= min(after)` (1,992,101 <= 2,000,000 <= 2,016,100, consistent) |

Differences from the Python tools, none of which changes what a vector greps for:

- `anchor-mix` and `proposer_replay` read the stored headers from `bodies-all` (each line carries the signed header); the Python tool reads
  `headers-all-parents.txt`, which lists the same 39,347 block roots. The canonical chain is found the same way (parent links from the highest header).
- `settlement_check.py` is ported whole by `settle::check` (a line-by-line port of its `main()`): the 14 per-key checks plus account removal (0914 / 0915 /
  091d-f, 0910 counts), key retire (0916 / 0917 / 0920 / kind-3 merge), the 0914 key counts, the 0901 tombstones and the 0x0b delete, the 0910 cursor flag,
  the predicted 0910 record and the claims ledger (`SettleReport::claims`, the `claims.py` dump of tool `settle`: 2,750 keys over the 13 blocks). Check names,
  counts and the `info:` lines are those of the Python tool; `tests/replay_ports.rs` compares the whole stdout and the claims JSON with the Python output
  stored in `testdata/reference/`.
- `proposer_replay.py` is ported whole: the replay carries the roster `first` / `active` flags (`first` = account not in the previous day's roster, `active` =
  voted within the last day and not `first`) and the lease removals and largest account share of each fixed day. The roster roots are recomputed with those
  flags (`roster_derive::roster_record`: leaf, Merkle-sum tree, `ChainRosterRoot`); `replay::roster_replay` (the `roster_replay.py` table) prints N, W, X, F, the
  root, the vote-field and stored-`0c17` matches, the fix block, lease removals and max share, and `tests/replay_ports.rs` asserts it line by line against the
  Python table (all 16 days equal, the 0c17 records of days 20779..20785 match). The proposer table itself is asserted equal to the Python output.
- The tools exit 0 even on a mismatch in two places (`anchor-mix`, `settlement_check`); the ports exit 1, which the vectors (rc 0) accept only when everything matches.

New data (public chain data only, copied from the spec repo's `data/`): `testdata/archive/bodies-all/*.txt.gz` (all stored blocks, 29 MB; no longer committed here: `scripts/link_chain_data.sh` links it from `MEME_DATA`, see `docs/CHAIN-DATA.md`; the replay vectors and tests skip without it),
`randao-mixes-all.txt`, `tdh-account-weights-20764-20784.json` (identity_final TDH weights of the applied days 20764..20784; 20780..20784 recomputed from Ethereum logs by the spec's `tdh_e2e.py` / `tools/tdh_derive_days.py`; since this table the replay forces no weight from a stored `0c17` W and no longer reads `cycle-20781..20784.json` or the snapshot `0c12` weights).

## Implemented in the PR 66-69 round

- `derived.*` (71 vectors, 9 kinds) and `rules.grant_lists` (7, in the same file) through `src/exec/ids.rs`, `src/exec/rules.rs::grant_lists`, `src/ed25519_check.rs` and the exec `Op::check` (`derived.payout_check`). `derived.id` includes the `category_id` vectors (A-Z bytes only; non-ASCII UTF-8 bytes are never changed, contrary to the note that it lowercases Unicode).
- `queue.*` (25: bucket, cost, run, staged_visible, staged_expire), `claim.credits` (10) and `state.opt_bytes` (3) through `src/workqueue.rs` (ports of spec `workqueue.py` and `tools/claim_credits.py`). The handlers do not call the `Queue` model yet.
- `tx.op`: the 0x902 recipient count / sum failure is list-level (detail 0x20000); check_grant key type 2 now runs the Ed25519 enrollable test.
- Not applicable in this crate (no code to change): the Windows go-back text already used target, current, target, current; there is no voter `proposer_valid` payload or grant-fetch code.

## Implemented earlier (round 3)

- `op.exec_model` (48) through `src/exec` (`check_op`, `base_op_work`, `apply`; same dispatch as `tests/ops_exec.rs`). Per vector: decode the tx, recover the signer, run `Op::check` and compare code and detail when the vector expects a check reject (23 full passes), compare the base-work table where the vector gives `work`, and where the vector expects `Ok` run the handler on an empty store and require status Ok plus the model's write tags. 23 vectors pass in full. The other 25 are reported as **partial**: their verdict (state codes `0x2xxx` such as ADDRESS_BOUND / HANDLE_TAKEN / DELEGATION_ABSENT, `see OPS-HANDLERS...` notes, the two policy/shared-create shape notes, or an `Ok` that needs existing records) depends on a pre-state the vector describes only in words. For those, `Op::check` acceptance and base work are compared, the handler outcome is not; `tests/ops_exec.rs` covers them with hand-built stores.
- `net.peer_id` (1): `conformance::ed25519_peer_id` builds the identity-multihash PeerId directly (protobuf `PublicKey{Ed25519, key}` = `08 01 12 20 <32 bytes>`, identity multihash `00 24`, base58btc) with no libp2p, so the default build stays socket-free.

## Implemented in an earlier round

- `release.*` (104 vectors, 15 kinds) in `src/release.rs`, from RELEASES.md and `tools/release_list.py`. The ECDSA check uses `k256` (`normalize_s`, then prehash verify). Error wording of the envelope and the signature file is compared exactly.
- `scan.bindings_call` (11) and `scan.pace` (10) in `src/scan.rs`: the budgeted 010d `bs_call` loop and the roster `scan_n`. `predict_sys::bind_scan` / `scan_pass` still take the per-block pace as an input (the real puts); they were not rewired to these functions.
- `settle.price_slot` (6) and `settle.pay_out_entry` (4) in `src/settle_price.rs` (tables A and B, offsets 0xe0..0x190, delivery mode 1 / 2). The loose constants in `settle.rs` are unchanged.
- `tx.op` `sig_list` and `op_check` (21 vectors with a non-null `op_check`, plus the 27 null ones, which are now actually checked) in `src/opcheck.rs`: `check_signature_list` and `Op::check` for every op the spec models (`0x101-0x10f`, `0x110`, `0x120/121`, `0x201`, `0x301`, `0x303`, `0x701`, `0x901-0x905`); an op with no model returns code `0xffff`. The Rules subset is the vectors' (`op_vectors.py` `VR`).
- `net.votes_page` (3) as `votes::votes_page`.
- Runner fix: `compare` used to skip an `error` key holding a string (only `error: true` was checked), which would have passed any wrong message; a string is now compared exactly (affects `release.envelope`).

Vectors that contradict the spec text: none seen. Caveats carried from the spec, not from the vectors: these four items (category_id tag, Ed25519 point test, the 0x902 sum error index, the Windows placeholder order) were [INF] in the spec and are now [BIN] (spec PR 69, implemented).

## TDH from raw Ethereum logs and the offline Ethereum checks (T4)

`meme-node tdh-derive --data <spec/data>` (src/tdh_derive.rs, src/eth_offline.rs) streams `eth-logs-tdh-20764-20785.jsonl.gz` (+ `eth-logs-26502320-26509993.jsonl.gz` for day 20785), runs the TDH engine on the logs at or below each cutoff block and compares history_count, counts, total_tdh, wallet_root, token_root and cycle_root with the 21 records of `cycles.json` and, for day 20785, with the TdhDailyApply item of block 37873: 22/22 equal. The committed account-weight tables are reproduced exactly (22/22 days, 311 accounts) and are only a cross-check; the roster replay derives its weights from the logs when they are present.

With the public Ethereum data of spec PR #82 (`ETH-OFFLINE-README.md`: blockHash map, boundary headers, floor proofs, eth_call totalMax, reconstructed bundle) `eth_offline.rs` closes T4 as far as the archive allows, all native (no network, no Python; keccak from `hash.rs`, own RLP reader and Merkle-Patricia proof verifier):

| Part | Result |
|---|---|
| (1) cutoff rule | 21/21 cycles (`eth_ingest.rs`); the headers of B and B+1 of 22 days are recomputed (RLP of the 21 Prague fields + keccak): 44/44 hashes equal, parent links, `ts(B) = t_N - 1 < t_N <= ts(B+1)`, hash/number/timestamp equal the cycle record (21 days) and `eth-headers-20785.json` (day 20785) |
| (2) floors | 22 account proofs (codeHash = the pinned Manifold hash, storage root as claimed) against `stateRoot(B)`, 22 storage proofs (round 1 slot 8, round 2 slot 7, Claim word 0 decode) for the 11 floor days (ids 571..579), storageProtocol only 2; the wide file (every minted id, 12,642 ids, 20,972 storage proofs) verifies too; proven `totalMax` equals the archived `eth_call` on 11/11 floor ids and 2,897/2,897 ids of the wide set; the TDH engine fed with the proven floors reproduces all 22 days (no search) |
| totalMax vs the old search | the search recovered 11 values (all the cap, 310) and equals `min(proven, 310)` on 11/11; the proven totalMax is 328 on all of them (above the cap, which the engine applies), so the search could only ever find the cap. The proven values are now the input; the search runs only as the comparison (`MEME_TDH_NO_SEARCH=1` skips it and saves about 50 s) |
| (3) history_root | recomputed with `blockHash` from `eth-blockhashes-*.tsv.gz` (201,702 blocks, 421,108 logs): 22/22 days equal on root and count. 21 are the `cycles.json` records; day 20785 has no cycle record, so its on-chain value is the `(history_root, history_count)` of the 62 non-abstain attest items with a = 20785 in blocks 37872..39197 (all agree). The 154 logs of day 20785 carry their own `blockHash`: 0 differ from the map |
| (4) HistoryBundle | NOT counted. `eth-history-bundle-20784.bundle.gz` (420,954 logs, 132 MB uncompressed, streamed) passes 14/14 of the checks that need only the bundle and public data: magic, header equal to the boundary headers, n == history_count, keccak trailer, every record equal to the committed log, address set, nothing at or after B, topic/index limits, order, one hash and time per block, strictly increasing block times, tx index <-> hash, block B names hash(B)/ts(B), rebuilt history_root equal. Not checkable: the file is a reconstruction from the same logs (no node-written bundle is archived: its start block, record order and bytes are inference), and the half of `HistoryBundle::check` that proves the logs against Ethereum (header chain from the anchor, receipt proofs of 201,702 blocks) needs receipts and headers that are not archived |

`verify-all` row T4 is therefore PARTIAL 3/4 (was 2/4): cutoff, floors and history_root reproduced; the bundle check is the open feature. About 65 s without and 115 s with the search comparison; the TDH derivation (4 days in parallel, each about 0.6 GB) dominates the ~4 GB peak, the streamed offline checks add under 0.5 GB.

## Rosters of days after the archive: C4, S5, T2 with the Mac chain export (day 20786)

The roster replay (`replay::derive_rosters`, shared by C4 and S5) took the weights of day 20785 as an empty table, so with the export in `MEME_DATA`
the roster of day 20786 came out wrong (318 keys instead of 319: the cycle record of 20785 omits account 83ee0458, weight 29,073) and C4, S5 had been
restricted to days up to 20785. Now `Tdh::new` also reads, for every day from 20785, the per-day `tdh-account-weights[-all]-<day>.json` tables with
`predict_sys::TdhTables::load`, the loader of the executor (the data folder first, then `testdata/consensus`); the days 20764..20784 keep their
own source (raw logs, else `tdh-account-weights-20764-20784.json`) and a day without a table is still a `MissingTdh` error, never empty. The
executor trace and the live feed (`Tdh::from_tables`) are untouched. Spec PR #96 made the same change in `roster_replay.py`.

What is checked for day 20786 (all by rule from the bodies, nothing forced): rosterRoot == the vote field x of the day; == the stored `0c17`
record (the export's `state-snap-41570-families.txt`, and the `0c17` ops of `state-log-commits-41571-42366`, are now laid over the archive's records
by `replay::stored_rosters`); == the roster the node served (`roster-current-<day>.json`, root and N/W/X/F recomputed from its entries, so keys,
accounts, weights and `first`/`active` flags). S5 verifies the 107 TdhAttest aggregates of the export against the rule-derived rosters (the 11 keys
granted in the export take their BLS pubkey from the grant item; the key id is its hash). T2 compares the day-20786 daily item (block 40708) and
the cycle root with `cycle-20786.json` (and day 20785 with `cycle-20785.json`).

| Check | archive only | with the export (spec main) |
|---|---|---|
| C4 | 54/54 PASS (was 53/53; +1 = the served roster of 20784), 16/16 days x | 57/57 PASS (was 53/54 FAIL), 17/17 days x, 8/8 stored `0c17`, served roster 2/2 (20784, 20786) |
| S5 | 416/416 | 523/523 (was 434/523 FAIL: 89 day-20786 attests on the wrong roster; after the roster fix five more, with 0..104 signers, failed only for the missing BLS pubkeys of the 11 new keys) |
| T2 | 10/10 | 14/14 |

Reported, not scored: `active-keys-20785.json` (305 keys) differs from the rule-derived active set of day 20785 (295 of 310 keys) by 10 keys that
it has and the roster record does not, although that record's root equals the vote x and the stored `0c17`: the file is a capture of the live API
from before the export, not the record. `active-keys-20786.json` equals the derived set (299). Not available in the export: a stored `0c17` for
day 20787 (the fix is at slot 47,280, past the tip), and the raw Ethereum logs of day 20786 (its weights are consumed from the committed table, as
for 20785; T4 does not cover 20786).
