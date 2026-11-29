# meme-node

An independent validator for the 6529 network, built from scratch. It is an alternative to the official 6529 Validator, whose source isn't public.

**Status:** verify mode works (432/432 checks on the 26 sample mainnet blocks). A TDH v1.4 module passes all 124 embedded vectors. Proposer selection is reproduced for blocks 1 to 9541. Full mode is not started.

## Run it

```sh
cargo run --release -- verify --bls          # all checks, incl. BLS (about a second)
cargo run --release -- verify -v             # every check, one line each
cargo run --release -- verify --json         # machine-readable report
cargo test --release
```

There is no CI workflow on purpose (GitHub Actions isn't paid for here). Run `cargo test --release --locked` and `cargo run --release -- verify --bls` locally before pushing.

Exit code is 0 only if every check passes. Inputs default to `testdata/` (small public fixtures copied from the spec repo's `spec/data/`; the large chain archive is not in this repo, see `docs/CHAIN-DATA.md` and set `MEME_DATA` to the spec repo's `spec/data`); pass `--blocks`, `--api`, `--pubkeys` to point at other data in the same formats.

## Whole-archive table (`meme-node verify-all`)

```sh
cargo run --release -- verify-all --data /path/to/6529-validator-binary/spec/data --sf /path/to/state-fixtures --report report.json
cargo run --release -- verify-all --data ... --only B1,B2,C10      # a subset
MEME_DATA=/path/to/spec/data cargo test --release --test verify_all  # block checks as a test
```

Runs, in Rust, every check of the spec's `VERIFIER.md` (39 rows: the 38 ids B1 to T6 plus C7s, the proposer check of stored side blocks) that has code here, over `bodies-all` (all 39,347 stored blocks, forks included), and prints one row per id: passed/total and a status (PASS, PARTIAL = short of total with the gap documented in VERIFIER.md or the check's own note, FAIL, ERROR). Checks with no Rust code are listed as `python-only` (none at present), `decoded-only` (B9, B10, R7) or `missing` (R6), so the gaps stay visible. The JSON report keeps every row's full note and timing. About 4 minutes on 4 cores. Exit code 0 only when nothing FAILs or ERRORs.

Current result on the full archive (39 rows): every Rust check passes except T4 (PARTIAL, 3 of 4 features: cutoff, floors by storage proof and history_root on 22 days are reproduced from the public Ethereum data in the spec archive; the node's own HistoryBundle and its receipt-proof half are not archived). S4 and C2 are 76,275/76,275 votes (each vote reads the RANDAO mix of epoch E-2 from the chain ending at its own head: walk back from the head to the last block with slot/8 <= E-2, so a canonical head older than that reads the mix after itself; the 73 votes whose mix differs from the canonical one all verify; 43 votes whose head is not archived use an including block's chain; day 20785 comes from the state at its 22:00 fix commit, because one account rotated its key afterwards; the 32 epoch<2 votes use the anchor mix and the genesis roster). C5-C7 cover every canonical block of days 20770-20785 (C5-C7 draw with the parent chain's mix and pool; C7 39,199/39,199; day 20785 weights are the 0c15 candidate weights of the state at its fix commit). C7s: the same rule on the 147 stored side blocks, with mix(E-2) and the voter pool of the block's own parent chain (votes included up to the parent, PROPOSER 16.3b), gives 147/147 (90/147 with the canonical mix; the canonical blocks also pass 39,199/39,199 with the stricter pool). C1 2569/2569, S5 416/416, T3 1581/1581, R4 826/826, R5 1369/1369. B9, B10, R7 are decoded-only and R6 is missing from the archive (no state below 37415). Run `verify-all` for the live table.

New block-level code lives in `src/verify_all.rs`: B1 to B8 over the whole archive (headers, body roots, section 1, rule at slot and canonical parent links, section limits from the schedule file, results root with the per-tx RU search, tx rules, section 4 grant signatures, per-key PoP and rejoin BLS). The rest reuses the existing modules (`bls_sweep`, `consensus::rosterfit` for S4/C2/C5-C7, `consensus::report` for C8/C9, `votes_check`, `state`, `state_predict`, `settle`, `roster_derive`, `tdh::vectors`). State files not found under `--sf` fall back to `<data>/state-full`, then `testdata/state-full`.

## Block executor (`meme-node execute`)

```sh
cargo run --release -- execute --data /path/to/spec/data --state-dir /tmp/exec-state --from 37414 --to 38240
MEME_DATA=/path/to/spec/data cargo test --release --test execute
```

Loads the 37414 snapshot into the on-disk state and re-executes blocks 37415..=38240: each block's writes are derived (RANDAO, checkpoints, fee market, votes, FFG epoch step, TDH attests and daily apply, grants, roster fix and lapse, roster scan, settlement and registrations), applied to the store, and the incrementally computed `StateCommitment` is compared with the header's `state_root`. 826/826 roots match, the derived write sets equal the real commits op for op, peak RSS about 53 MB. Two inputs are still read from the real commit (the TDH account weight leaves and the identity-number address). See `docs/EXECUTOR.md`.

## Chain export for the spec repo (`scripts/export_chain_mac.sh`)

One read-only command on the Mac that exports everything past block 39199 (bodies, headers, cycle records, active keys, state snapshot/commits, the executor trace) in the format the spec's `tools/ingest_export.py` expects, with a redaction gate and a sha256 manifest. It never pushes. See `docs/EXPORT-MAC.md`.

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
| `committee.membership` | every API voter of a vote slot is inside the committee rebuilt from the roster and the RANDAO mix of epoch-2 (22 slots) | committee-trace.md |
| `bls.vote_committee` | the aggregate vote signature verifies against sum(multiplicity x pk) in committee seat order (39 votes) | committee-trace.md |

## Known limits (spec gaps)

- `tx` parses the general SignedTx envelope (optional fields, signature section) but only BalanceTransfer has a typed body and txId. For other ops the signature section is found by scanning [INF], and the layouts of present optional fields are [INF]. Other ops need MISSING Part 2 A.
- Committee construction (sorted roster, shuffle, contiguous cut, C=1, seat order = cut order) is confirmed on the day-20784 votes. It needs the epoch mixes, which are bundled for epochs 4870 to 4895 (folded from the canonical chain, equal to the stored mixes); `consensus --dump-mixes FILE FROM:TO` regenerates them. Other days need the roster of that day (the bundled one is day 20784).
- Finality, state root and rule-version handling are not done yet; the proposer is open from rule 3.

Gaps and new findings are written back to `spec/MISSING.md` in `6529-validator-binary`.

## Rules

Static data only. This program never runs the official binaries and never reads the official validator's `keys/`, `signer/`, `secrets/` or `tor/` folders. Chain data is read-only. Commit only public chain data.

## Where the knowledge lives

| Repo | What it holds |
|---|---|
| [`6529-validator-binary`](https://github.com/eduardocruz/6529-validator-binary) | The official validator 0.27.1 binaries we work from. `spec/HANDOFF.md` is what's verified, `spec/MISSING.md` lists what's still needed. `spec/spec6529.py` is the reference implementation, checked by `verify_all.py`. |
| [`6529-tdh-node`](https://github.com/eduardocruz/6529-tdh-node) | Older independent TDH work. Not a base for this repo; the binary's embedded vectors are authoritative. |
| [`6529-client`](https://github.com/eduardocruz/6529-client) | A Rust library and CLI that build and sign chain transfers locally. |

## Real chain data, `--seg` and finality

- `verify --blocks bodies-34700-37774.txt --rosters DIR --bls` runs over the real body exports of the spec repo's `data/chain-exports` branch: all 3080 blocks (and the 502 of `bodies-9400-9900.txt`, fork siblings included) pass header, body root, results root, vote format, proposal signature and RANDAO reveal. `--rosters` adds the pubkeys of earlier days' keys. Without an API dump the tx checks are structural only (`tx.decode`, `tx.sender`).
- `verify --seg CHAIN_DIR [--heights A:B]` reads blocks straight from the `.seg` files (read-only scan, same rule as the spec's `dump_bodies.py`), so it can run against a whole chain folder.
- `consensus --scan ... --anchor ... --rosters ... --ffg-bodies BODIES...` prints, per target epoch, the weight of distinct committee members whose included votes name the canonical checkpoint (last block with slot <= 8E). The target roots all match the canonical chain, but the per-day roster is not known (see MISSING), so the ratios are approximate. The finality step (`ffg::step`: prev_pass = 3A > 2X, cur_pass = 3B > 2X, bits, the four FFG rules) replays 46 of 46 stored 0c1a steps (epochs 5164 to 5210) from tallies computed on the bodies with the live roster (X = active-key weight 627,687,601); the replay is a `finality.step` check in verify, and `consensus --ffg-bodies ... --finality-records FILE` recomputes it from the bodies.
- `consensus ... --ffg-bodies BODIES --fork-window N` replays LMD-GHOST (`forkchoice.rs`: viable child with the greatest (subtree weight, block root), larger root wins ties) at every fork whose siblings are all in the exported bodies, using the votes carried in blocks up to N slots after the fork (latest message per validator, live roster weights). In the 3080 exported blocks that is 5 forks, and the canonical child wins all 5 (5 of 5 had votes for a child). Boost and viability are in the pure model but untested on data.
- `verify` also checks the TDH side of the chain: the five real cycle roots (`tdh.cycle_root`, 5/5), the daily-apply item of block 35030 against its stored cycle header (`tdh.daily_apply`), and the 80 TdhAttest items of day 20784 (`tdh.attest_sig`, with `--bls`: signers = bitmap bits over the key_id-sorted roster, least-significant bit first, over K(T("6529.TdhAttest.v1") || NETWORK_ID || U(a) || U(b) || agree_root || U(f))). The wallet and token roots themselves need the TDH outputs and are not recomputed.

## Generic op decoder

`src/opschema.rs` decodes any op body from `testdata/op-schema.json` (spec `data/op-schema.json`, 48 user ops plus variants such as IdentityCreate2) and hashes it with generic EIP-712 (`encodeType`/`hashStruct`, opt transparent). It reproduces the 5 real BalanceTransfer txIds and round-trips synthetic bodies for every op. Wire layouts of non-transfer ops are [INF] until a real example appears on chain; verify reports them as `tx.schema` when a block contains one.

## Full-chain run (`meme-node fullchain`)

Inputs: the 8 `bodies-all` chunks of the spec repo (37,914 bodies), the parents header scan, the registry (`testdata/consensus/registry-0c13.txt`), the live roster and the 212-key genesis roster.

- `meme-node verify --blocks bodies-all.txt`: every structural check passes on all 37,914 bodies, including section-4 auth items (137 parse, 136/136 grant signatures recover the account).
- Per-day rosters (`testdata/consensus/day-rosters.txt`): genesis keys plus section-4 grants at the 22:00 UTC fix, minus removed keys found exhaustively with the BLS vote aggregate as oracle (removals come from the keys absent on the next day, plus the kind-3 rejoin key of its day). 73,081 of 73,181 votes verify against their day's roster; the 100 others sit on days 20770/20771 and a few single votes (fork mixes).
- Proposer: rules 1 and 2 are exact (9541/9541). From rule 3 the voter window E-7..E-4 is used with per-key weights = the cycle identity final of day D-1 split across the account's keys by the latest grant's bps (largest remainder; `testdata/consensus/account-weights.txt`), with the roster-slot mode (slot%8==1, E%4==0, all seats ordered by account then key id) and the rank-1 backup draw. Primary match per block: 20775 2603/2703, 20776 2645/2712, 20777 2720/2758, 20778 2469/2746, 20779 2691/2756, 20780 2665/2744, 20781 2679/2739, 20782 2700/2752, 20783 2684/2742, 20784 2658/2723. Genesis keys use the bps of the genesis roster file and keys of accounts the registry no longer knows take the day's snapshot weight (`key-weights-spec.txt`, PROPOSER.md 14.4-14.5). Day 20778 has two windows that miss (spec thread investigating). Roster-slot slots still match only about 80-88% (primary plus backup). The lease/zero-weight rule is not ported; rosters come from the BLS search.

## State root (`meme-node state-root`)

`src/state.rs` recomputes the header `state_root` of block 37846 from the stored state (`testdata/state-full/`, exported from the node's store): the two tries (AppStateRoot, RegistrationRoot), the TxHistory and TdhCycleAcc accumulators (the exported Beside is the one after block 37847, so the last TxHistory peak is dropped), the embedded 5-entry rule schedule root, and the 18-word `StateCommitment`. roster(D) is required and roster(D+1) is optional (zero words if absent). Result: MATCH (`0x3240ad4a...eee8`; 4649 + 4431 trie leaves). The dashboard shows it, and `cargo test state::` covers it. Spec: `state-root-verify.md` update 5.

`meme-node state-replay` replays the snapshot at commit 37414 plus every commit up to 38240 (`testdata/state-full/*.gz`), recomputes the state root of each block from its Beside entry (trying every fork candidate) and compares it with the stored header (headers 37400-38281): 823 of 823 blocks match. Skipped for missing data: 37415 (no Beside of its parent), 37837 and 37838 (incomplete Beside entries).

`meme-node state-predict --bodies <bodies...>` predicts, per block, the ops of the commit from the body and the prior state, and compares them with the real commit. Matching so far (826 commits): 0c10 randao state 826/826, 0c11 randao mix puts and prunes 931/931, 0a05 fee-market price on tx-less blocks 1652/1652, 0c19 participation bitmaps 467/467 (day 20784 blocks; day 20785 has no recovered roster). The commit range holds no transfers (no 0202/0901 nonce or tx writes: the 0901 puts are daily payouts), so transfer prediction cannot be tested on it. Not yet predicted: 0911, 0a06/0a07 (fee shares), 0c1a finality, 0c12/0c15 roster-account records, the 0912/0913/0916 and 0d.. daily-apply families.

Update: `state-predict` now also covers 0c18 checkpoints and pruning (209/209, STATE-TRANSITION V2), 0a06 fee-share windows (5644/5644) and 0a07 (422/422) for day 20784 blocks (V3: amount = sum of the slot committee's weights), and 0c19 including the prunes (572/572).

Update: `state-predict` also matches 0912 per-key vote stats (12579/12579) and 0c1a finality weights on same-epoch blocks (332/332), both for day 20784 blocks with bodies (up to 37774); the vote-credit rule is from STATE-TRANSITION V4 (0912 adds the full key weight, 0c1a the active weight).

`meme-node settle-check` ports the settlement per-key amounts (issuance, make_split, share, vesting; SETTLEMENT.md) and checks them against commits 37874..37886: 0916 w0 = X 318/318, w1 = release 315/315, 0920 bytes 315/315, 0902 issued 13/13, 0910 rules 5/5. The walk order and budget, account removals and w2 are not ported.

Update (daily apply): `state-predict` now reports commit-level coverage (`predict-commits.json`: a commit is fully predicted when every real op is predicted with the same value and no predicted op is wrong). 777 of 826 commits fully predicted and 90,626 of 94,997 real ops (before this change: 0 and 23,220 under the same strict definition). New families: 0911 and 0912/0913 creation, 0c12/0c15 vote touches, roster(20785) rebuilt from 0c13/0c15 at the 22:00 fix, attest items (0922 0923 0924 0d07 0d0a 0d0b, 0d05/0d06 tally with active weights), daily apply (0001, 0d03, 0d08, 0d09 and the day-2 deletes). Not predicted: the settlement writes (0901, 0902, 0910, 0912/0913 deletes, 0914-0917, 091d-091f, 0920), section-4 joins, the 0d clean step after a day roll, 0d0c, 010d, 0c16/0c17 fix. `settle-check` walk model is now the step model of SETTLEMENT.md section 14 (`settle::walk_stop`): 13 of 13 stops (was 8 of 12 plus the rollover); the work limit 2,720,000 is still fitted.
