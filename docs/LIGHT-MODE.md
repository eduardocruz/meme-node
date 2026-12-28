# Meme Watcher, light mode

Status: **written and tested on the loopback harness and the archive, never run on the live network.**
"Meme Watcher" is the read-only product (this mode); "Meme Node" is reserved for the full validator. The
product entry is `meme-watcher run` (below); the development CLI entry is `meme-node watcher` (alias `light`, needs `--features live`); the library API is `meme_node::light`
(`LightNode`, `NodeCfg`), which the `meme-watcher` binary and the tray app wrap.

```
meme-node watcher --data-dir DIR --peers peers.txt [--socks 127.0.0.1:9250] [--status-port 8650]
                  [--count 16] [--checkpoint-every 256] [--state-dir STATE] [--no-gossip]
```

`meme-watcher run` (what the menu-bar app and the service units start) turns light mode on whenever it starts the follower (`--socks` and
`--peers`, or `MEME_WATCHER_SOCKS`, `MEME_WATCHER_PEERS`, `<home>/peers.txt`; build with `--features live`). Everything lives under
`<home>/follower/light/`. `GET http://127.0.0.1:6540/api/status` then carries, next to `state`, `version` and the update fields:

| field | meaning |
|---|---|
| `verified_height` | tip height: every block up to it passed the hard checks, in chain order |
| `finalized_height` | height of the block the FFG tracker finalized (0 until the first finalization) |
| `head_height` | height of the fork-choice head among the blocks held (never below `verified_height`) |
| `head_slot`, `peer_head_slot` | slot of our tip, and the head slot announced by the peer in `chain-status` (field E, a slot: slots have gaps, the archive ends at height 39199 = slot 43144) |
| `state` | `synced` when the tip is within 4 slots of `peer_head_slot`, else `following`; `starting`, `error`, `offline` as before |
| `light` | the full verifier report (per-check pass/fail/skip, failures, RSS, rate) |
| `state_root_check` | the opt-in executor level (below): `off` (default), `waiting`, `tracking`, `halted` or `mismatch`. **Not part of `verified_height`** |
| `state_root_reexecuted_height`, `state_root_reexecuted_blocks` | highest height whose state root was re-executed from a trusted pre-state and equals the header's, and how many blocks matched in this run (null / 0 when off) |

(`src/watcher_status.rs`; the tray parser `src/watcher_tray.rs` reads the first three and `state`.)

All the rules of `docs/FOLLOWER.md` apply unchanged: passive only (it never publishes, votes, signs, relays or serves;
`policy.rs` still gates every network action), a fresh throwaway libp2p key, its own Tor, nothing of the official
validator touched, addresses redacted in every log. The only addition is a status endpoint bound to `127.0.0.1`
that serves one JSON document (off unless `--status-port` is given).

## What it does

It pulls blocks with `chain-blocks` range requests (from height 0 on a fresh data dir, then continuing from the tip) and
receives the `chain-block` gossip topic (every message still reported Ignore, nothing is forwarded). Every block is
handed to the verifier the moment it arrives, in chain order. A gossip block that is not the next block is checked on
its own and given to fork choice as a side block (parent known) or counted as ahead (left to the range request).

Checks per block (`src/light/verifier.rs`); each ends Pass, Fail or Skip, all three counted per check:

| check | what is verified | on failure |
|---|---|---|
| `header` | network id; at height 0 the block root gives the mainnet chain tag `4b67ba7b8c3e6971` | block refused |
| `body_root` | body parses, body root equals the header's | block refused |
| `results_root` | empty block has the empty results root; blocks with transactions are a counted Skip (needs execution) | refused / skip |
| `parent` | parent is the tip, height + 1, slot increases, section-1 context (slot, ms, epoch, day, rule, parent) equals the header | block refused |
| `rule` | header rule equals the rule schedule at the slot | counted, kept |
| `proposal_sig`, `randao` | BLS proposal signature and RANDAO reveal of the proposer key. **Fail closed**: an unknown proposer key on a non-genesis block is a `proposal_sig` refusal (see the threat model) | block refused |
| `grants` | section-4 key grants: wallet signature and per-key PoP; rejoin signature. A verified grant adds its keys | counted, kept |
| `proposer` | proposer draw: primary or rank-1 backup (`proposer_valid`), per-day weights, voter window E-7..E-4 | counted, kept; Skip without a roster for the day, or when a vote of the window could not be checked |
| `votes_struct` | the `Votes::apply` rules (window, checkpoints, counts, repeats) | counted, kept |
| `votes_bls` | each vote aggregate verified against the committee of its day roster and the RANDAO mix | counted, kept; Skip without a roster for the day, or when a signer's key is unknown (the vote is then not tracked) |
| `ffg` | FFG tracker step (justified, finalized, bits) and its monotonic invariants | counted, kept; Skip when the epoch's day has no weights or a vote of the block could not be tracked |
| `forkchoice` | LMD-GHOST store: block inserted, votes admitted, head | counted, kept; Skip while the justified epoch's day has no confirmed weights |
| `beside` | TxHistory and TdhCycleAcc accumulators extended per block | counted, kept |
| `state_root` | with `--state-dir` (verified snapshot plus commit log): snapshot commitment equals the header state root at its height, then every commit's recomputed root equals the header's | counted; Skip without state |
| `exec_root` | **opt-in executor level, a separate claim** (next section): the block was executed over a trusted pre-state and the re-derived state root equals the header's. Recorded only when the level is on | Fail counted and kept (never refuses); Skip with the reason |

A refused block does not advance the chain; it is logged (`light: FAIL block N check C: reason`,
`REFUSED`), kept in `light/rejected/` (capped at 100 files) and the follower keeps going (it asks again on the next
poll). A soft failure is counted, logged and kept (its inputs, rosters and weights, are reference data that may be
incomplete). Nothing is dropped silently: Skips are counted too, with their reason in the block report.

### Threat model: what is checked, skipped, and refused

- **Authenticated, hard refusal**: network id, body root, parent link and section-1 context, the proposer's BLS signature over the block root and the
  RANDAO reveal. The proposer key comes from the bundled key list or from a section-4 grant/join of a block this verifier already accepted
  (grants are signature- and PoP-checked first, kept in `new_keys` and written to the checkpoint, so a restart keeps them).
- **Unknown proposer key: refused, not held.** A non-genesis block (chain or gossip side block) whose proposer key is in neither place is a
  `proposal_sig` refusal; it never reaches fork choice. An earlier version counted this as a Skip and accepted the block unauthenticated, which
  let anyone forge a block under an unlisted key id. Refusing (rather than queueing the block) keeps unverified data out of every state
  structure. Liveness cost: a legitimately new proposer whose join sits in a block this node has not verified yet is refused until that join
  arrives; the follower re-requests, so in-order sync recovers on its own, but a gossip side block is simply dropped. A key that is published
  nowhere stalls the chain at that block until its key is supplied (`pubkeys.txt` in the data dir).
- **The key map maintains itself; the bundled files are the fallback.** Keys come from three sources, merged by key id with `or_insert` (a key
  already supplied is never replaced): (1) the section-4 grants of the blocks (the grant item carries the 48-byte key; 17 of the 330 day-20787
  roster keys exist only there), (2) the `0c13` registry records and roster `.ce` records, (3) the bundled lists (`validator-pubkeys.txt`,
  `-registry-extra.txt`, `-late.txt`, and `<data-dir>/light/pubkeys.txt`), which go stale as the chain grows and now only fill what the chain
  data does not give. Every entry must recompute: `header::key_id(pk)` equals its id. **The light verifier** learns grant keys as it goes and only
  from a grant of a block it has accepted (all hard checks pass) whose wallet signature and per-key PoP verify (`grants_check`); a grant in a refused
  block, with a bad PoP or signature, or in a gossip side block teaches nothing, and the learned keys are not usable for the block that carries
  them (the proposer check runs first). Test: `tests/light_grant_keys.rs` (synthetic signed grants: learned and then authenticating; bad PoP, bad
  signature, refused block and unknown proposer teach nothing). **Offline runs** (verify-all B8 and S1-S5, the BLS sweep, `verify`) pre-scan every
  body's grants first (`data::scan_grant_pubkeys`, `data::learn_grant_keys`; an archived chain is not an attack surface for key ids, which are
  self-certifying). With `MEME_DATA` set, `tests/key_map_from_chain.rs` resolves the late keys and (with the Mac export) all 330 day-20787 roster
  keys from bodies and records with `validator-pubkeys-late.txt` left out.
- **Two genesis keys from the roster records.** The public keys of `b7e26f26...` and `fbc308d3...` are not in `validator-pubkeys.txt`, but the
  roster `.ce` records carry a public key beside every key id (152-byte record: key id 0..32, public key 32..80), and the bundled genesis roster
  (`testdata/consensus/rosters/day-20769.ce`) lists both. The key map is built from the key list, the registry and these records; a pair is admitted
  only if `header::key_id(pk)` (`K(T("6529.KeyId.v1") || U(4) || K(pk))`) equals the record's key id (test
  `genesis_keys_from_roster_records_are_bound_to_their_key_id`). The 125 archive blocks they proposed (38 and 87) are real `proposal_sig` and
  `randao` Passes; there is no pin list and no exception. Over the archive replay (39,200 blocks, 0 refused, 0 failed) `proposal_sig` is
  39,199 Pass, 1 Skip (the genesis block, which has no proposer), 0 Fail, and `randao` the same. Nothing is accepted without a key.
- **Votes**: an aggregate is a Pass only when every signer's key is known and the aggregate verifies. An aggregate with an unknown signer key is a
  counted `votes_bls` Skip and is **not tracked**: it feeds neither the FFG tally nor fork-choice weights, and the block's `ffg` check and the
  proposer-window check become Skips (as for a day without a roster). Refusing the whole block would let one unlisted voter stall the chain;
  a Skip is honest and moves nothing.
- **Skipped (counted, reason in the report)**: results root of blocks with transactions, body root and state root of blocks with content this build does not understand (see "Newer chain rules"), any check whose roster or weights are not known yet,
  state root without `--state-dir`. A Skip never counts as a Pass and never advances finality on its own.

Reference data (`src/light/refdata.rs`) is bundled from `testdata/` (validator key list, per-day roster key lists for
days 20770-20785, the key registry, account weights, release schedule, anchor). Days past the bundle get their roster from one
of two places, in this order:

1. `<data-dir>/light/rosters.txt` (same format as `testdata/consensus/day-rosters.txt`, plus `pubkeys.txt`): an operator-supplied
   roster of a day always wins. It carries key ids only; the weights of such a day come from the old account-weight path.
2. **Derived from the verified chain** (below), once the voters confirm it.

When neither exists the vote, proposer and FFG checks of that day are counted Skips, never Passes.

## Newer chain rules: fail safe, never silent (`src/light/compat.rs`)

The chain gets new rules (announced: identity moves onto the chain with the v28 validator, v29 soon after), and a pre-v28 build will meet
transaction types, record versions and rules it does not know. It never crashes on them, never counts them as verified, and never stalls
without saying why. What happens, case by case:

| Case | What the verifier does | Status |
|---|---|---|
| Transaction of an unknown op type (anything but a BalanceTransfer, or an op version other than 1), unknown tx envelope version, undecodable tx | Its txId (EIP-712 digest) cannot be computed, so the body root cannot be recomputed. The block is accepted on what can be checked: network, parent link, section-1 context against the header, proposer BLS signature, RANDAO reveal, proposer draw, votes (structure, BLS aggregate), FFG, fork choice, key grants. `body_root` and `results_root` are counted **Skip** with the reason (`unknown tx type 0x0a01 v1`), never Pass, so the body is not bound to the signed header for that block. The transaction-history accumulator gets a hole from that height: `beside` and `state_root` are Skip from there on (also after a restart, `acc_gap_since` is in the checkpoint). | `partially_verified_blocks`, `unknown_tx_blocks`, `unknown_tx_types`, `first_unsupported_*`; state `needs_update` |
| Unknown body section id, unknown section-4 item kind, unknown vote participation version | Block accepted and counted partial. An unknown section whose presence makes the body root differ is a Skip (not a refusal); the same mismatch with only known parts stays a hard refusal. Unknown item kinds are Skips, not failures. | same |
| Header `rule` 6 (validator 0.28.0, observed from slot 47520 = day 20787, `fork_schedule::OBSERVED_RULES`) | The `rule` check is a Pass against the observed schedule (a rule-5 header at a rule-6 slot is a Fail). The state transitions of rule 6 (identity import commits) are not modelled (`MODELLED_RULE` = 5), so the block is counted partial ("rule 6 is in the schedule but its state transitions are not modelled"), `beside` and `state_root` are Skip from the first rule-6 height, state `needs_update`. | `partially_verified_blocks`, `acc_gap_since` |
| Header `rule` 12 to 19 (public validator 0.31.18, slots 67,680 / 70,560 / 73,440 / 76,320 / 79,200 / 93,600 / 99,360 / 110,880, `fork_table::ROWS`) | The `rule` check is a Pass against the table (a rule-N header one slot before rule N's slot is a `rule` failure). The block is only partly verified: "not recomputed", because the new end-of-block queues (hold queue from rule 17; outbox, bridge, delivery from 18; payments, champions, pools from 19) change the state root with no transaction and are not modelled. The executor stops with a named `unsupported: header rule N` gap, never a `state_root_mismatch`. Header, signature and randao stay hard. A transaction whose (code, version) is in the rule-19 registry (`tx_types::registry`, 213 pairs) and open at the block's rule is skipped and counted as `work_unknown_txs` (op known by name, per-op work not modelled); any other pair is counted as unknown only. | same |
| Header `rule` newer than the bundled release schedule | The `rule` check is a Skip (not a failure); the other checks run. A block that fails its signature under a newer rule is still refused (hard) and the reason names the newer rule. The state root is Skip from there. | same |
| Body version other than 1 | Verification **stops** at that block: it is not processed, nothing is stored as rejected, no failure or refusal is counted (not evidence of tampering), the chain tip stays at the previous block. The follower keeps polling (so an update plus restart resumes without a resync). | `verification_stopped_at`, state `needs_update` |
| By-range answer or gossip with a block record or signed-header record version this build does not read | The records before it in the same answer are verified, the answer stops at the unreadable one with the reason. Gossip is unauthenticated: it is counted (`unsupported_gossip`) and only three such messages set `needs_update`. | same |
| `chain-status` answer with a version word other than 0001, identify `protocol_version` different from ours, peer without `chain-status`/`chain-blocks` at our versions | The session ends with `needs update: ...` instead of a generic error; the peer-protocol reason is shown in the status. | state `needs_update`, `first_unsupported_reason: "peer protocol: ..."` |
| A panic inside the verifier (a case nobody anticipated) | Caught per block. The verifier halts at that block (its state may be half-updated, so no further checkpoint is written; a restart resumes from the last good one) and reports `internal error while verifying block N`. The process keeps serving the status endpoint. | `verification_stopped_at`, state `needs_update` |

Not changed: a tampered body of an understood block, a bad signature, a wrong parent are the same hard refusals as before; the executor still
stops at `unsupported:`; archive replay (39,200 blocks, 0 refused, 0 failed) takes the same path as before: every archive block was accepted with a recomputed body root, which already requires known transaction types, sections and rules (the new branches only replace what used to be a hard refusal or a failure).
`needs_update` is sticky for the process (counters are per run); `update_available` (the signed self-updater) is reported next to it unchanged.
Blocks accepted as partial stay in the chain history, but a fully verified state needs a build that knows the new rules and a resync from a
checkpoint taken before the first unsupported height (`first_unsupported_height`).

The status document (`/api/status`, `light/status.json`) adds `needs_update`, `partially_verified_blocks`, `unknown_tx_blocks`,
`first_unsupported_height`, `first_unsupported_reason`, `verification_stopped_at` at the top level, and the full `light.compat` object
(`unknown_tx_types`, `unknown_txs`, `unreadable_blocks`, `unsupported_gossip`, `acc_gap_since`, `reasons`). Synthetic-block tests:
`tests/light_newer_rules.rs`.

### A new ledger rule (Rule Set 20 and later)

A block of a rule this version does not know is never a reason to stop. The follower accepts it on what the header binds (network, parent, slot, proposer signature, RANDAO) and marks it partly verified; a section-1 context or empty-block results root that no longer fits is a counted note, not a refusal (`rule > max_rule`). The executor records the first such block (`exec-failures.json`, kind `unsupported`, plain words), applies nothing, keeps its store at the block below, and waits. It writes no divergence mark.

- **Snapshot below the activation.** From rule 20 on, the state the first block of a new rule runs on is saved as a `PINNED` kept snapshot before the block is run, so it is never rotated away (`KEEP_MAX` counts only unpinned ones).
- **Resume by a newer version.** At open, a block that an older version could not run or did not reproduce, with no divergence mark, is run again from the store as it is; the blocks in between come from the saved blocks on disk. A store that did apply a wrong block has the mark and restarts from the newest kept snapshot below it (the existing rule).

## Executor-verified level: the state root re-executed on live blocks (opt in)

Status: **implemented; the executor (`ExecCheck`) is tested on the archive (blocks 38501..38580, with a restart in the middle and an injected root change) and the
verifier wiring on synthetic chains; never run on the live network and not yet on any block past 43875.** Off unless you ask for it; with it off nothing here is recorded
and the status document has no `exec` object (`tests/light_exec.rs::off_by_default_nothing_is_recorded`).

**Two different claims, never merged.** `verified_height`, the `checks` table and `finalized_height` say: header, proposer, FFG, votes and
fork choice checked. The executor level says one thing only: *the header's `state_root` was re-derived by running the block's body over the
previous state* (`state_predict::predict_tx`, the code behind `meme-node execute`, docs/EXECUTOR.md). It reports under its own names
(`light.exec`, the `exec_root` check, `state_root_check`, `state_root_reexecuted_height` / `_blocks`) and never raises `verified_height`. It
also never lowers it: a block is still accepted or refused on the hard checks alone.

**The pre-state problem and the choice made.** The follower holds no full state, no live peer serves a snapshot, the archive snapshot is at
37414 and the newest state log slice ends at 43288 (the 43511..=43647 identity import needs the export's state log), and raw identity-phase
state (43511+) is local-only data that must not ship. So the executor cannot start from the network. It starts from a directory the operator
produces locally from the chain export:

```
meme-node execute --data spec/data --state-dir /private/exec-43875 --to 43875 --save-resume   # writes exec-resume.json next to the store
MEME_WATCHER_EXEC_DIR=/private/exec-43875 meme-watcher run ...        # or: meme-node watcher ... --exec-dir /private/exec-43875
```

`--save-resume` writes `exec-resume.json` (height, root of the last block, Beside accumulators, day rosters and key weights, parent slot) and
checkpoints the store, only when no block was applied without matching (an "unsupported" or "no data" stop before a block is fine). The watcher
copies the seed into `<data-dir>/light/exec/` and advances the copy; the seed is only read. The seed may hold identity records: keep it on the
machine that made it, never commit or share it. The pre-state is *trusted* in exactly one way: it is the output of an executor run whose every
block matched its header, and it is bound to a chain by the root of its last block (the next block's `parent` must equal it, else the executor
halts with "the pre-state is not on this chain").

**Per accepted block** (chain blocks in order; gossip side blocks are not executed): the executor predicts the writes, applies them to its own
store, folds the Beside accumulators, computes both trie roots and the 18-word commitment, and compares with `header.state_root` (and, for blocks
with transactions, the executed resources and results root with the header's). Outcomes:

| Outcome | `exec_root` | What it means |
|---|---|---|
| Match | Pass | re-executed root equals the header's; `reexecuted_height` advances |
| Mismatch | Fail (soft: counted, logged, kept in `last_failures`; the block stays accepted) | executed and different. The store is no longer a chain state: the executor halts for good and writes `exec-diverged.json`, a restart then refuses the store (log: `executor level OFF`) |
| Skip, block at or below the pre-state | Skip | blocks the node verified before the seed's height; nothing to do |
| Skip, anything else | Skip, and the block is counted **partially verified** (`partially_verified_blocks`, `needs_update`), once, at the stop | the executor lacks something: header rule above 6, the rule-6 import window 43511..=43647, a TDH weights table of an applied day, a transaction it does not model (any op but BalanceTransfer from a bare secp256k1 wallet to an address, every failure path, a tip), a vote whose key weights are unknown, a gap or a different parent, an unreadable body, a store error, a panic (caught) |

After any stop the executor stays halted for the process: a block it did not execute leaves its store one block behind, so later blocks cannot be
compared, and each later block is a counted Skip "executor halted: <reason>". Nothing here can produce a Pass without an equal root, and no outcome
sets anything to "verified".

**Restart.** The store and `exec-resume.json` are updated after every matched block. At start the executor checks that the store's sequence number
equals the record's height (an interrupted write is refused, not guessed), then replays the blocks still in `light/recent/` above its height
(`exec_catch_up`), so a restart inside the recent window (finalized height - 64) loses nothing. A longer outage, or a halted executor, is repaired
by running `execute --save-resume` over the missing blocks into a new directory and reseeding (delete `light/exec/`).

**TDH weights.** Each daily apply needs `tdh-account-weights[-all]-<day>.json` (the same files `execute` reads from `spec/data`). The executor looks in
`<data-dir>/light/`, `light/exec/` and the seed directory; the first block that applies a day without a table halts it ("no data: TDH weights of day D");
dropping the file in and restarting resumes through the catch-up.

**Live-block replay (run-6 data).** Once a chain export past 43875 lands in `MEME_DATA` (docs/EXPORT-MAC.md), `MEME_DATA=... cargo test --release --test
light_exec blocks_beyond_43875 -- --nocapture` executes up to 43875, carries on into the new blocks through the node's executor and prints where it
stops and why; it fails only on a Mismatch. `archive_blocks_match_through_the_light_executor_across_a_restart` does the same from 38500 (or 40000 with
the 2026-11-29 export), restarts in the middle and injects a changed state root.

**What remains (not done, in order of value).**
1. Nothing has run on live blocks: the executor beyond 43875 is untested, so expect `Skip` stops until run-6 data shows which rule 6 / rule 7 steps are missing.
2. No snapshot over the network: a seed must be produced offline and moved to the watcher machine; a pre-state served by peers (or checkpointed by the chain) would remove it.
3. The 43511..=43647 import window is not runnable in the node (no oracle); seeds must start at 43648 or later, which needs the export's state log for the `execute` run.
4. No queue or retry: a block that stops the executor is not revisited except through restart plus the `recent/` window; a table-missing stop is the common case.
5. Tip path, non-BalanceTransfer ops, transaction failure paths, rule 7: not modelled (docs/EXECUTOR.md lists them).
6. `results_root` of a block with transactions stays a Skip in the verifier; the executor compares it internally (`tx_blocks_matched`) but it does not upgrade that check.
7. Only blocks of the verifier's chain are executed; reorgs of executed blocks are not handled (a store is a single line; the parent check halts it).

## Roster derivation from verified blocks (`src/light/rosters.rs`)

`replay::ChainState` is the streaming form of the roster replay that `verify-all` runs over the archive (`replay::derive_rosters`;
the batch tools drive the same code, `tests/replay_ports.rs` pins it). The verifier hands it every accepted block. From the blocks alone
it takes the section-4 key grants and rejoins, the TDH-apply items (which day's weights are applied), and the votes (which keys voted, hence
which accounts stay active and keep their lease). At the 22:00 line of each UTC day it builds the roster of the next day: the lease pass,
the account weights split over the keys, the `first` / `active` flags, the roster root.

The derived roster is **not trusted until the chain confirms it**. The votes of a day carry the root of the roster they were cast under
(vote field `x`); the root commits to every key, weight and flag. The roster is used (committees for `votes_bls`, weights for `proposer`,
active weights for `ffg` and `forkchoice`) only while every `x` seen for that day equals the derived root. A first vote of the day confirms
it; a vote naming another root withdraws it (status `mismatch_days`, a loud log line) and the checks go back to Skip. Until the first vote
of a day arrives its roster is `unconfirmed` and unused. An old checkpoint without roster state, a derivation error, or a queue overflow
turns the feed off with a stated reason (`rosters.state` is `unavailable` or `dead` in `/api/status`), never into a Pass.

Measured on the archive with the bundled rosters of days 20775 to 20785 removed (`derived_rosters_stand_in_for_the_bundle_on_later_days`):
every one of the 14 derived days (20772..20785) is confirmed by its voters and equals, key for key, the roster the BLS vote oracle
recovered; `votes_bls` 72,796 pass, 0 fail, 3,277 skip; `proposer` 39,178 pass, 0 fail, 21 skip; `ffg` 39,199 pass, 0 fail (with the full
bundle the numbers are 69,851 / 37,837 / 39,199 pass: derivation checks more than the bundle does, and agrees wherever both exist).

### What a live node must still bring in: the TDH weight table of each applied day

The one input the chain does not carry is the per-account TDH weight (identity final TDH) of each day the chain applies. The chain
commits to it (the cycle root in the apply item, `beside`'s `TdhCycleAcc`) but not to the table itself. Days 20764 to 20785 are bundled
(`testdata/archive/tdh-account-weights-20764-20784.json`, `testdata/consensus/tdh-account-weights-20785.json`, equal to the on-chain cycle records, T4).
For every later day the operator, or whatever the node's package ships, puts a table here:

```
<data-dir>/light/tdh-weights.txt        (<home>/follower/light/tdh-weights.txt for meme-watcher run)
# day wallet weight        wallet = 20 bytes hex, 0x optional; weight = identity final TDH (integer)
20786 0x001d61493f8f404a0830873a7b95bf9cead58ae2 644601
20786 0x01ac9c8027c3c91c49b33d1dd084ed5b87c7dc92 514008
```

The same shape as `testdata/consensus/account-weights.txt`. Produce it from the public Ethereum TDH contracts with the spec's
`tdh_e2e.py fetch` + `tools/tdh_derive_days.py` (or `tdh_derive::derive_day`, which does it from raw logs and checks the cycle root against the chain).
The file is read at start and re-read while the node runs (every 8 blocks while a roster waits for a table, every 256 blocks otherwise);
tables of days 20764..20785 in it are ignored, a malformed file is ignored with a log line. A wrong table cannot produce a Pass:
the roster built from it would not match the root the voters name, so it stays unconfirmed or is withdrawn.

When a roster is due (the 22:00 block of a day) and the table of the applied day is missing, **blocks queue** instead of being guessed
around: the derivation pauses at that block, every later accepted block is kept (bounded: 48 MB, about 9 days of the archive's vote
density; `roster-queue.jsonl`, rewritten with each checkpoint) and, the moment the file has the day, the queue replays and the roster is
built exactly as it would have been. Votes and proposers checked while the roster was unknown stay counted Skips; nothing is re-graded.
Past the cap the feed stops (`dead`); then supply the table and resync (delete `light/checkpoint.json`, a few minutes at 130 blocks/s).
`/api/status` -> `light.rosters` shows `built_days`, `confirmed_days`, `unconfirmed_days`, `mismatch_days`, `applied_tdh_day`,
`waiting_for_tdh_day`, `queued_blocks`. Confirmed rosters are appended to `light/rosters-derived.txt` (a record in the `rosters.txt`
format; never read back).

The derivation has to see the chain from the genesis block. A checkpoint written before this existed has no roster state: the feed is
`unavailable` for that data dir (stated in the status) until it is resynced.

## Fork-choice window trim and the store's block gate

The store (`fc_store.rs`) refuses a block whose parent is not in the tree (code 1), and walks every parent back to the first slot of the
finalized epoch, which must land on the finalized root (code 4); a base block above that slot is a walk past the root (`WalkPastRoot`).
The verifier bounds memory by rebuilding the store at an anchor once its window passes 640 blocks (and at restart). Until 2026-11-29
the rebuild made the anchor a store of epoch 0 at the anchor's slot: every replayed block hit `WalkPastRoot`, the store held the anchor
only, and each later block failed with `Refused(UnknownParent)` (a full archive replay: 640 pass, 38,559 fail). The rebuild now installs the
anchor as the finalized and justified checkpoint of its epoch (`Store::update`), the anchor is always the checkpoint block of that epoch
(the finalized block itself, or, when finality has stalled or the finalized block left the window, the canonical block with the greatest
slot at or below an epoch's first slot), and the store's refusal codes stand unchanged. `tests/light_replay.rs` asserts 0 `forkchoice`
failures on the whole archive and, fast, across two trims and a restart.

## Persistence and resume

`<data-dir>/light/`: `headers.log` (every accepted signed header, about 0.5 KB, kept forever), `recent/` (full blocks;
bodies below `finalized height - 64` are deleted), `rejected/`, `roster-queue.jsonl` (blocks waiting for a TDH table, usually empty),
`rosters-derived.txt`, `checkpoint.json` (written atomically every
`--checkpoint-every` accepted blocks, on status ticks and at shutdown), `status.json`, `state/` (the `DiskState`
store of the state check). The checkpoint holds the roster replay (accounts, keys, leases, the last days' rosters), the RANDAO epoch mixes, voter sets, key grants, the FFG tracker, the
fork-choice window and recent votes, the Beside accumulators (the "keep headers and Beside accumulators" rule of
`docs/MEMORY.md`), counters and the last failures. A restart loads it, rebuilds the fork-choice store at the saved
finalized checkpoint and continues at tip + 1; tested (`tests/light_replay.rs`, `tests/follow_loopback.rs`).
A reorg of already stored blocks is not handled: the next range answer will not link, the follower logs it and drops
the peer after three failures (loud, not silent).

## Bounded memory

Every in-memory structure is bounded by epochs or windows, not by chain length: RANDAO mixes (24 epochs), voter sets
(12 epochs), committees (6 epochs), day rosters (4 days), FFG tally and checkpoint-root table (pruned to `Y - 8`
epochs; `FfgTracker::prune_chain`), the fork-choice store (it has no pruning of its own: it is rebuilt at the finalized
checkpoint when its window passes 640 blocks (the anchor is always a checkpoint block: at or below the first slot of the finalized epoch it carries, which is what the store's block gate walks to; see below), and if finality stalls it is re-anchored half a window back and the block
reports a Skip), vote dedupe (48 slots), the failure ring (64), the decompressed public-key cache (one entry per key).
Grants are kept (they are rare). State lives in `DiskState` (disk LSM, incremental trie-root cache, budgets set in
`state_check.rs`: 8 MB memtable, 8 MB cache, 8 MB trie cache).

## Measurements

Machine: 4 vCPU Intel Xeon 2.1 GHz, 16 GB, Linux, release build, **shared with other builds** (load average 12 to 15), so
the speeds are conservative. RSS from `/proc/self/status` (`VmHWM` peak, `VmRSS` current).

### Long replay of the archive (the same code path)

All 39,200 archived canonical blocks (heights 0..39199, 69 MB of bodies as gossip messages), 2026-11-29, release build.

| Run | Peak RSS | Wall | Result |
|---|---|---|---|
| `meme-node light-replay` in process, with the state check on (`--state-dir spec/data/state-full`: snapshot 37414 loaded into `DiskState`, 827 state roots recomputed) | **56.4 MB** (56,440 kB `VmHWM`; rosters derived from the chain are fed, 2026-11-29) | 333 s, 118 blocks/s | 39,200 accepted, 0 refused, 0 failures; `forkchoice` 39,104 pass, 0 fail, 122 skip (votes waiting for their head); `state_root` 827 pass, 0 fail, 38,373 skip (no state below the snapshot or above the last commit); finalized height 39175, head 39199. Without `--state-dir`: 56.3 MB, 295 s |
| `meme-node watcher` (the follower's real libp2p client, request-response, framing, gossip off) against `examples/loopback_archive_peer` on 127.0.0.1 (own process, mock SOCKS5 proxy), 64 blocks per request | **22 MB** (measured before rosters were fed, not re-measured; 22,368 kB at the last status flush; the status line shows 16 MB at 4.5k blocks and 21 MB from 34k blocks on) | 306 s, 128 blocks/s | 39,200 accepted, 0 refused, 0 failures, `verified_height` 39199, `finalized_height` 38785, `head_height` 39199 |

Both are far under the 500 MB budget (about a ninth with rosters fed). The resident set grows slowly with chain length, about 0.2 MB per 1,000 blocks (kept
grants, the key cache), not with state size: state is on disk. On disk the watcher keeps about 69 MB after the full replay (`headers.log` at
about 0.5 KB per block, the recent window of bodies, the checkpoint, the `DiskState`). What does not carry over to the live chain: the archive has
no transactions in its range beyond the counted skips, and the live state is far larger than the 9,000-leaf snapshot; the state check runs
only where a snapshot and commit log exist (see below), so the live figure is the second row without state, which is the measured one for
the follower plus verifier. `docs/MEMORY.md` has the numbers for the state store itself (2M synthetic records stay near 32 to 40 MB).

`meme-watcher run` against the same loopback peer (2 s catch-up pace, 16 blocks per request) reported `verified_height` 239 after 50 s, with
the `light` object and the three heights present in `/api/status` and parsed by `meme-watcher status` and the tray parser.


## What live data is still needed to validate it

1. A first run on the real network (`docs/FOLLOWER.md` section 6, steps 2 to 7) to confirm the `chain-blocks` response
   framing, which has never been captured. The loopback peer implements it as read from the binary.
2. TDH weight tables of the days after 20785 (`tdh-weights.txt`, above). Rosters of later days are derived from the verified blocks and
   confirmed by the voters, but have only been exercised on the archive (days 20772..20785, with the bundled rosters taken out) and on the
   queue and resume paths. The first live day past the bundle (20786 onward) is the first real test; it needs the weights of the day the chain has
   applied by then (20785, bundled, or 20786). Without a table the checks of that day stay Skips.
   Closed (PR on `tdh-day-tables-roster`): the batch replay (`replay::derive_rosters`, `verify-all`) no longer applies an empty table for day 20785.
   For days from 20785 it reads the per-day `tdh-account-weights[-all]-<day>.json` tables through the executor's loader
   (`predict_sys::TdhTables::load`), the same tables the live feed is given. With them every archive root (16 of 16 days) is unchanged and the
   day-20786 roster of the Mac chain export is derived by rule: rosterRoot equals the vote field x, the stored `0c17` record (state snapshot 41570)
   and the roster the node served (`roster-current-20786.json`, 319 keys, 299 active). The served cycle record of 20785 omits account 83ee0458
   (weight 29,073), which is why the earlier tables gave 318 keys.
3. State roots (see "Executor-verified level" for the opt-in re-execution; the paragraph below describes the commit-source check): a live node has no commit source (the light verifier, unlike `docs/EXECUTOR.md`'s `execute`, does not execute blocks; the executor needs
   a snapshot of the live height, which no live peer serves yet, and borrows two TDH-derived inputs from the commit log) (executing blocks is a later phase). The state check is exercised on
   the archive snapshot and commit log only. Blocks with transactions have no results-root check until execution exists.
4. Reorg and fork behaviour on the live chain (the archive has only the canonical chain plus 147 stored fork blocks;
   boost, ties and marks never occur in it).
5. Real gossip timing: whether a non-forwarding subscriber stays in the mesh long enough to receive blocks, and the
   status poll answers of live peers (fields A, C, F of Status are unknown).

## Files

`src/light/{refdata,verifier,rosters,state_check,persist,node,status,archive}.rs` (`replay.rs` for `ChainState`), run integration in
`src/follower/live/run.rs` (`Config.light`), CLI in `src/main.rs` (`watcher`, `light-replay`), loopback peer
`examples/loopback_archive_peer.rs`, tests `tests/light_replay.rs` (including the derived-roster replay and the missing-table queue),
`light::rosters` and `replay::live_tests` unit tests (fast, `testdata/` only), and `light_mode_follows_verifies_and_resumes` in
`tests/follow_loopback.rs`.


## State recomputation for rules 6 to 9 (Meme Watcher 0.3)

The executor level (`light::exec_check`) now models header rules up to 9 (rule 9 is modelled like rule 8 by the executor, official 0.31.0 entry from slot 56160). It reuses the forward executor as a library: `state_predict::predict_tx` (with `tx_exec`, `exec/*`, `day_roll`), and the rule schedule `execute::known_schedule` (file entries 1..5 plus the real entries of rules 6 to 9; `meme-node execute` takes the same one). Nothing of the models is copied into the watcher.

- **Fully verified (state recomputed)**: a block of rule 6, 7, 8 or 9 whose header state root equals the root the executor computes from the previous state and the body (`exec_root` passes). Counted in `light.verification_summary` ("N block(s) of the newer rules fully verified ...") and logged at each checkpoint.
- **Partially verified**: every other block of those rules, with the precise reason in the log and in `first_unsupported_reason`: no state snapshot; below the snapshot height; a TDH weights table or wallet-leaves file missing (for example the day-20789 table at block 49195); an op or day-roll step the executor names as unsupported; a gap in the blocks fed to it; a header rule above 9. The block is still checked for format, signatures, votes and finality. A state root that does not match is a failure (`exec_root`), not a partial.
- **State source**: the executor starts from a snapshot at height S: either `MEME_WATCHER_EXEC_DIR` (a `meme-node execute --save-resume` directory) or the newest kept snapshot at or below the verifier's tip, `<home>/kept-snapshots/<S>/{state.snap.gz (6529STATE1), exec-resume.json}`. It then executes S+1, S+2, ... in order, comparing each header root; the blocks it is fed after a restart come from `light/recent/` (64 blocks). Blocks at or below S, and every block when no snapshot exists, keep the level they had before (header, signatures, votes, finality, rule), partial for rules 6 to 8. While running, the executor store writes a kept snapshot every 2,880 matched blocks (64 MB each, at most 6; the oldest is pruned). Re-anchoring after a halt (for example the table of day 20789 arrives later) means restarting from a kept snapshot below the halt and feeding the blocks after it; fetching those blocks again from peers is not implemented, so it works only while they are still in `recent/`.
- **Cost**: the executor is in the follower's own thread, never in the dashboard thread; the store runs with 8 MB memtables and 8 MB caches; loading a snapshot reads the 64 MB file once (about 100 to 200 MB peak while seeding). Measured on the Mac: 2,559 blocks in about 50 s.
- **Not claimed**: only the unit test with a synthetic pre-state runs in this repository for rules 7 and 8 (the real pre-state is not committed); the real-chain evidence is the Mac execute runs (rule 7 and 8 reproduced through block 49194).


### Where the first state comes from, re-fetching, and the real-data run

**A fresh install cannot build its own first state.** The executor needs the full chain state at some height. No state exists before the first snapshot: the committed `testdata/state-full/state-snapshot-37414.snap.gz` is the earliest (anything before height 37,415 is the accepted known limit), and following the chain forward from it stops at block 43,511, the rule-6 identity import, which needs the export's state log (local-only data). So a snapshot taken after 43,647 is unavoidable as a bootstrap file for any state recomputation of rules 6 to 8. From that first snapshot on the watcher is self-sufficient: it writes its own kept snapshots with their resume records (`keep_snapshot_if_due`, every 2,880 matched blocks, at most 6 unpinned ones; see Pinned seeds), seeds from the newest one at or below the tip, and re-fetches what is missing. Without a bootstrap snapshot the watcher stays at the level it had (header, signatures, votes, finality, rule; partial for rules 6 to 8) and says so ("no state snapshot").

**Making a bare snapshot seedable** (the Mac's `~/.meme-watcher/kept-snapshots` files are bare `6529STATE1` snapshots without the Beside accumulators, rosters and block root that the executor also needs):

    meme-node seed-kept --data <the folder meme-node execute --data reads> --snapshot <bare snapshot file> --kept <folder>

writes `<folder>/<height>/state.snap.gz` and `exec-resume.json` (accumulators from the canonical blocks 1..=height of the chain export, the header of block `height`, the rosters, the parent slot from the state). The snapshot is read only. If `<folder>/<height>` is an existing file of that name the command refuses (use another folder and move the result in). Point the watcher at the folder by putting the result in `~/.meme-watcher/kept-snapshots/`. A snapshot that is not the state of the block at its height fails at the first executed block (visible mismatch), never as a silent pass.

**Pinned seeds** (the keeper keeps at most 6 snapshots and drops the oldest, so a long-lived Watcher loses its first seed after about 17,000 matched blocks; a seed you need must be pinned). A kept directory that contains a file named `PINNED` (any content, an empty file is fine) is never evicted by the keeper, never replaced by a later write of the same height, and does not count toward the cap of 6 (`light::exec_check::PINNED_MARKER`, `prune_kept`; the 6 are counted over the unpinned ones only). Seeding is unchanged: the Watcher starts from the OLDEST kept directory at or below the verifier's tip, pinned or not, so a pinned seed that is older than every other kept snapshot is the one the executor level runs from and every block from it on is re-executed and checked. To pin: build the seed with `seed-kept` into a scratch folder, move `<folder>/<height>` into `~/.meme-watcher/kept-snapshots/` and run `touch ~/.meme-watcher/kept-snapshots/<height>/PINNED` (stop the Watcher first); to unpin, delete the file (the next prune may then evict it). Test: `a_pinned_kept_snapshot_survives_pruning_and_stays_the_oldest_seed`.

**Re-fetching** (`light::refetch`): when the executor starts behind the verifier's tip and the next block is no longer in `recent/`, the node asks the peer again for exactly those blocks over the watcher's existing `chain-blocks` request path (passive: read requests only, nothing published). At most 16 blocks per request, one request every 2 s, 1,500 requests per episode, a gap of at most 20,000 blocks (a larger gap is refused: import a newer snapshot). A block is used only if its root equals the root of the header the verifier already verified and logged in `headers.log` and it links to the previous one. While it runs, live blocks are skipped with the reason "catching up" (partial for rules 6 to 8) and the status says "Catching up: fetching blocks again from the peer, next height N of M". A halt for a missing TDH table ends by itself at the next start (and at each checkpoint) once the table is in the data folders; the blocks since the halt are then fetched again.

**Real-data run (the Mac)** `tests/light_exec_seed.rs`, `#[ignore]`d, needs the 64 MB snapshot and the private chain export:

    MEME_WATCHER_REAL_SNAPSHOT=~/.meme-watcher/kept-snapshots/<the 46635 snapshot file> \
    MEME_WATCHER_REAL_BODIES=<spec repo>/data   `# the folder execute --data reads: canonical-chain.txt and bodies-all/` \
    cargo test --release --test light_exec_seed real_chain_from_the_kept_snapshot_46635 -- --ignored --nocapture

It expects blocks 46636..=49194 all fully verified (state recomputed) and, at 49195, the partial reason "TDH weights of day 20789" (if the folder holds that table the run says so and goes on). `MEME_WATCHER_REAL_FROM` / `_TO` change the heights (default 46635 / 49194).

## Keeping the contents of blocks (0.3.13)

The Watcher used to keep the full contents of only the newest 64 blocks (`light/recent/`) and about 0.5 KB per block (`headers.log`) for the rest, so a ledger re-check after an executor fix had to download blocks again. Now the full block message (header, body, votes) of every block from `keep_bodies_from_height` on is kept:

- **Setting**: `keep_bodies_from_height` in `config.json`, or `MEME_WATCHER_KEEP_FROM` (wins). Default 37,415 (0.3.29; before: 43,511, Nov 30 UTC, day 20787), the first block after the start state the background replay ships with (docs/EXECUTOR.md update 15s). `0` = off, the old 64-block window.
- **Storage**: `light/bodies/seg-<start>.bin.gz`, 256 blocks per segment, append-only gzip members of `u64 height | u32 len | raw block message` records, plus `index.json` (a cache, rebuilt from the files when missing or stale). Blocks leave `light/recent/` for a segment in batches once they are older than the window; a file is removed only after its block reads back from the segment. Nothing is pruned automatically below or above the budget.
- **Reading**: `LightNode::body_for(height)` (recent window, then segments); `light::bodies::read_raw` for the page and `/api/block/<h>/txs`. The executor's catch-up (restart, re-anchor, `refetch_pump_local`) runs from it, up to 2,048 blocks per pass.
- **Size**: about 0.7 KB per block compressed (measured on the fixtures: 1.26 KB raw, 0.70 KB gzip), so about 0.7 MB per 1,000 blocks; 60,000 blocks is about 42 MB, far under the 500 MB budget. `/api/status` has `bodies` (`bodies_kept`, `bytes_on_disk`, `first_height`, `last_height`, `budget_bytes`, `over_budget`, `warning`, `plain`, `backfill`), the page shows `bodies_line`. Over budget only warns.
- **Backfill**: verified blocks at or above the start height whose contents are missing are looked up in `chain/raw` first, then asked from the connected peer (`chain-blocks` by range, 32 per request, one request per 3 s, backing off on errors), only while the node is at the tip. Every block must match the verified header's root and its body root. Heights the peer does not serve are counted as "not available from peers"; 20 unusable answers in a row pause it until the next start. `set_peer_oldest_body_slot` takes a peer's oldest body slot when the status carries one (no field of chain-status is known to carry it yet).

## Background ledger replay from the oldest kept snapshot (0.3.21)

The live executor follows the tip from its own anchor and, after a failure, re-anchors on the next kept snapshot above it, so blocks below that anchor used to stay amber for good. `LightNode::replay_open` / `replay_tick` now run a second, paced executor from the OLDEST kept snapshot whose next block is stored (`light/recent`, `light/bodies`) over the stored blocks up to the live executor's start, no peer needed (store `light/exec-replay/`, removed when done, marker `exec-replay-done.json`). A block is green only when its recomputed state root equals the header's; a mismatch goes into `exec-failures.json` and the replay re-anchors on the next kept snapshot. The 20,000-block refetch limit counts only blocks that would be fetched, not the ones the raw store holds. Plain line: "Recomputing the ledger from block A, now at B of C"; `/api/status` `exec_replay`. Details: docs/EXECUTOR.md update 15k.

## Block 81,503 and a body layout newer than understood (0.3.14)

0.3.13 stopped at block 81,503 (rule 16): "body root mismatch", refused 70 times. Cause: the block is the first with a WAVE_POLICY_REPLACE (0x0502 v1), and this build computed its txId wrongly, so the body root differed from the signed header's. Two faults, both in `opschema` (fixed, test vector `testdata/block-81503-wave-policy-replace.hex`):

1. `DecisionConfig` lacked `ballots`, `threshold`, `holdMs`, `maxWinners` (added with rule 7, official `chain-tx` `schema.rs`, "P61 1.16 (rule version 7)"), so the EIP-712 type hash of every op that embeds it was wrong (WAVE_POLICY_REPLACE: now `0x9087afad...`, as in `data/rule19-op-bodies.json`).
2. An absent optional hashed as 32 zero bytes. EIP-712 sees no `Option`: an absent value is the zero value of the inner type (official `Registry::enc_data`, `Opt(inner)` transparent). For a struct (`decision`) that is the hashStruct of the all-zero struct; for `bytes` the hash of the empty string.

Safe degrade (any further layout change): for a block of a rule above `compat::KNOWN_BODY_RULE` (11) whose body does not parse or whose body root cannot be reproduced, the verifier no longer refuses and stops. It accepts the block as partly verified ("body not understood for rule N"), keeps it, and still enforces the header, proposer, parent, slot, rule, signature and RANDAO checks. The body-dependent checks (body root, section-1 context, results root, the tx-id history) are skipped and counted; `compat.layout_newer_blocks` and `/api/status` `layout_newer_blocks` / `layout_newer_note` say so in plain words. `update_required` is NOT set (the chain can still be followed and authenticated by its block makers); it is set only when the body version itself is unreadable (unchanged). Rules up to 11 stay fail-closed byte for byte.
