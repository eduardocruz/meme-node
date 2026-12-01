# Fork schedule

Meme Node reads its fork tables from a data file, not from constants in the code: `data/fork-schedule.json` (embedded in the binary as the default; code in `src/fork_schedule.rs`). The default holds exactly what the 0.27.1 validator embeds, and nothing invented.

## What 0.27.1 embeds

There are two different tables. Only the first one has an end date.

### 1. The Ethereum table (this is what ends on 2027-01-15)

Source: `spec/ETH-INGEST.md` 6 and 13.3, `spec/MISSING.md` (status 2026-11-28). A 0x78-byte struct is built inline in three places in the binary (`eth::anchor::bootstrap_unchecked`, `validator::compute::light_client_anchor`, `node_compute::source::EthSource::poll`), so no config, checkpoint or release feed overrides it.

| field | value |
|---|---|
| beacon forks (epoch) | Phase0 0, Altair 74240, Bellatrix 144896, Capella 194048, Deneb 269568, Electra 364032, Fulu 411392 |
| horizon epoch | **502988** = 2027-01-15 00:03:35 UTC (genesis 1606824023, 12 s slots, 32 slots per epoch) |
| weak-subjectivity limit | 3532 epochs (about 15.7 days) |
| scan horizon | unix 1799971200 = 2027-01-15 00:00:00 UTC, `ScanConfig::mainnet` (`MAINNET_HORIZON`), day 20833 |
| execution header schema | (family, from, schema): (0, 12965000, 0), (0, 15537394, 1), (1, 1681338455, 2), (1, 1710338135, 3), (1, 1746612311, 4), (1, 1764966487, 5); family 0 keys on block number, family 1 on timestamp |

The 2027-01-15 end comes from the horizon epoch: `bootstrap_with_schedule` answers `UnknownFork{epoch}` for any epoch at or past 502988, so the light client cannot follow Ethereum beyond that date. Days whose cutoff is at or past the horizon wait on Ethereum forever, and the node makes no daily TDH signatures from then (`signsNoMore`). It keeps following the chain and voting, and raises an `UPDATE_DEADLINE` alert from 48 hours before.

### 2. The 6529 rule schedule (rules 1 to 5, no end date)

Source: `spec/RULE-SCHEDULE.md`, decoded from the 1472-byte `schedule-v1-v5.bin`. Each entry is (rule version, params, activation slot `a`, activation time `b` in ms, zero word).

| rule | from slot | activation (UTC) | params it sets |
|---|---|---|---|
| 1 | 0 | 2026-11-13 12:00 | the 81-parameter base set |
| 2 | 10080 | 2026-11-17 00:00 | none (code paths only) |
| 3 | 12960 | 2026-11-18 00:00 | 0x040c, 0x0904, 0x090b, 0x090c |
| 4 | 18720 | 2026-11-20 00:00 | 0x0105 |
| 5 | 27360 | 2026-11-23 00:00 | 0x0711, 0x0712, 0x0a01, 0x0a04 to 0x0a09 |

The file carries no end. Rule 6 ("identities and award claims") is compiled into 0.27.1 but its entry is not in the file. A rule version is activated only by an entry of the `RuleSchedule` file, so the 0.27.1 binary cannot activate rule 6 by itself. The entry names its import file by hash in param **0x061b**, and the node must hold that file (records are applied 8192 per block, param 0x061d). The schedule root commits every activated entry, so a node whose schedule differs forks. The upgrade path is a new release that ships a longer schedule file plus the import file.

So: fork activation is "the entry's slot is reached"; rule versions are the entries; adding a rule version needs a release (new code for the rule, if any), the entry, and for rule 6 the import file.

## Data file

```
{ "format": 1, "schedule_version": N, "checksum": "sha256:<hex>", "body": { provenance, ethereum{...}, rules{...} } }
```

* `checksum` is the SHA-256 of the compact JSON of `body` (field order of the Rust structs). It catches corruption and careless hand edits. **It is not a signature**: anyone who can write the file can recompute it. Trust comes from where the file comes from (review of the PR that changes it, or the operator who sets the override), see below.
* `ethereum.schedule_ends_at_epoch` and `rules.schedule_ends_at_slot` are the explicit end markers. The shipped file says: Ethereum schedule ends at epoch **502988**; rule schedule ends at slot **180000** (2027-01-15 00:00 UTC). The second marker is our own conservative choice: 0.27.1 has no rule entry after 5 and stops reading Ethereum at the horizon, so we do not claim to know which rule is in force after it. It is not a statement that the network ends.
* Lookups: `beacon_fork_at_epoch/slot/time/day`, `check_eth_time`, `execution_schema_at`, `rule_at_slot/epoch/day`, `day_first_slot`, `day_of_slot`. Everything at or past an end marker returns `ScheduleError::PastEnd` ("fork schedule ends at epoch 502988; ..."). The replay code asks `rule_at_slot` and fails loudly past the end instead of using rule 5.
* Validation (on every load): first entry at 0 (rule 1 from slot 0), strictly increasing epochs/slots, consecutive rule versions, `activation_ms = genesis_ms + slot * slot_ms`, an end marker after the last entry, schema keys increasing per family, 64-hex import hashes.

## Using and overriding it

* Default: the embedded copy of `data/fork-schedule.json`.
* Override: `ForkSchedule::load(Some(path))`, or the environment variable `MEME_FORK_SCHEDULE=/path/file.json` (what `ForkSchedule::active()` uses). A bad override is a startup error, never a silent fallback to the default.
* An override must **extend** the shipped schedule: the shipped forks, rule entries and schema entries stay as they are, constants stay, `schedule_version` does not go down, and ends only move later. Otherwise it is refused, so an override cannot rewrite history.
* CLI: `meme-node fork-schedule [--file F] [--epoch N] [--slot N] [--day N]` prints the schedule and looks things up (exit 1 on a past-the-end answer); `meme-node fork-schedule --seal F` recomputes the checksum of an edited file after validating it.

## Update procedure

1. Learn the new entry from a trustworthy source (below). Do not add an entry from a guess.
2. Copy `data/fork-schedule.json` (or the current override), append the entry and move the end marker later:
   * new beacon fork: add `{name, epoch}` to `ethereum.beacon_forks`; raise `schedule_ends_at_epoch` (and `scan_horizon_unix`) to the new known end; add execution schema entries if a header format changed.
   * new rule: add a rule entry with `version` = last + 1, `from_slot`, `activation_ms = 1794571200000 + from_slot * 30000`, `params_changed`, and for rule 6 the `import_hash` (param 0x061b) plus the import file itself; raise `rules.schedule_ends_at_slot`.
   * bump `schedule_version`.
3. `meme-node fork-schedule --seal <file>` (refuses a file that is not monotonic or that changes shipped entries), then `meme-node fork-schedule --file <file> --epoch N --slot N` to check the new ranges answer.
4. Add the expected lookups to `src/fork_schedule.rs` tests (the shipped file is pinned by `embedded_file_is_the_0_27_1_table`; when the default changes, update the `builtin()` table and regenerate with `MEME_WRITE_FORK_SCHEDULE=1 cargo test --release fork_schedule::tests::write_builtin`, then run the tests again).
5. `cargo test --release`, `meme-node verify-all` and `meme-node conformance` must stay at 100%.

Who signs: today nobody cryptographically. The schedule is accepted by review of the pull request to `main` (shipped default) or by the node operator (override file). The checksum only guards against corruption. A real signature (for example an Ed25519 key of the project maintainers, verified before `check_extends`) is not implemented; the 0.27.1 release list uses a signed `releases.json` + `.sig`, and a Meme Node release feed would need its own key. Open decision for the maintainers.

## What happens when the real network passes 2027-01-15

Known (from the 0.27.1 binary, static analysis):

* The official 0.27.1 validator stops reading Ethereum at the horizon. Its light client returns `UnknownFork` for epoch >= 502988; days whose cutoff is at or past it wait for ever; it makes no TDH daily signatures, but keeps following and voting, and does not crash.
* Updates reach it through the signed release list; a newer build carries a different table (the only way to change it).
* Meme Node with the shipped file: the same horizon. Rule and beacon lookups past it return an error naming the file to update. Nothing is silently extrapolated.

Not known:

* Which beacon forks Ethereum will have after Fulu, and when (any fork after epoch 411392 is unannounced in the spec). A new fork changes the fork version used by the light client and the SSZ shapes, so a table entry alone may not be enough: code for the new fork may be needed.
* Whether the network will ship rule 6 or any other rule, its slot, and its import file hash. 0.27.1 has rule 6 compiled in but unscheduled.
* The horizon of the next official release and whether day 20833's TDH cycle will be computed by the network or skipped.
* Whether the official network keeps producing blocks (voting) after the horizon; we expect so from the binary's behaviour, but have not seen it.

What we do before the date: watch the signed release list (`releases.json`) for a build with a longer schedule, decode its schedule file and Ethereum struct with the spec tools (static analysis only), and publish the new entries here through this procedure. Until then the node refuses to guess.

## Observed rule 6 (run 4, validator 0.28.0)

The chain runs rule 6 from slot 47520 (first header with rule 6: height 43511, slot 47521; spec STATE-TRANSITION V26.1; the slot is inferred from the day boundary). The 0.27.1 schedule file and `data/fork-schedule.json` are unchanged; `fork_schedule::OBSERVED_RULES` appends rule 6 for the header `rule` checks only (`verify-all` B4, the light verifier). Rules after 6 are not appended and stay "newer than this build". `MODELLED_RULE` (5) marks what the executor and the state root cover.

## Observed rule 7 (run 7, validator 0.29.0)

The chain runs rule 7 from slot 50400 (first header with rule 7: height 46328, slot 50400 = first slot of day 20788 = 2026-12-01 00:00 UTC; the last rule-6 header comes just before it). The slot is exact to the day boundary, like every earlier rule. Nothing is read of rule 7's parameters or state transitions: `OBSERVED_RULES` gets `(7, 50_400)` only so the header `rule` check passes, and blocks under it are partly verified exactly like rule 6 (the state root is not recomputed; `MODELLED_RULE` stays 5). The Meme Watcher therefore keeps following and verifying headers, proposers and votes through the rule-7 boundary and shows "partly verified" there. Needs the 0.29.0 binary or a captured RuleSchedule entry to say more.
