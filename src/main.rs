use anyhow::Result;
use clap::{Parser, Subcommand};
use meme_node::{data, verify};
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Parser)]
#[command(name = "meme-node", version = meme_node::version::CLAP_VERSION, about = "Independent 6529 validator (staged: verify -> consensus -> full)")]
struct Cli {
    #[command(subcommand)]
    mode: Mode,
}

#[derive(Subcommand)]
enum Mode {
    /// Read-only conformance: recompute everything the spec defines and compare with real blocks.
    Verify {
        /// Blocks, JSON lines {height, slot, rule, header, body} (spec repo `blocks-dump.txt` format).
        #[arg(long, default_value = "testdata/blocks-dump.txt")]
        blocks: PathBuf,
        /// Read blocks straight from the `.seg` files of a chain folder instead of `--blocks` (read-only scan).
        #[arg(long)]
        seg: Option<PathBuf>,
        /// With --seg: only heights FIRST:LAST.
        #[arg(long)]
        heights: Option<String>,
        /// Local-API JSON lines {route, body} for cross-checks (optional).
        #[arg(long, default_value = "testdata/node-json.txt")]
        api: PathBuf,
        /// Validator public keys, `key_id pubkey48` per line.
        #[arg(long, default_value = "testdata/validator-pubkeys.txt")]
        pubkeys: PathBuf,
        /// Directory of day roster `.ce` files; their pubkeys are added for proposers of earlier days.
        #[arg(long)]
        rosters: Option<PathBuf>,
        /// Also run BLS checks (block signatures, RANDAO reveals, vote aggregates). Slower.
        #[arg(long)]
        bls: bool,
        /// Print every check, not just failures and the summary.
        #[arg(short, long)]
        verbose: bool,
        /// Emit the full report as JSON instead of text.
        #[arg(long)]
        json: bool,
    },
    /// Consensus: score the proposer model on the header scan, or probe hypotheses on the sample blocks.
    Consensus {
        #[arg(long, default_value = "testdata/node-json.txt")]
        api: PathBuf,
        /// Sample blocks, used for the fallback probe.
        #[arg(long, default_value = "testdata/blocks-dump.txt")]
        blocks: PathBuf,
        /// Header scan (`headers-all.txt`).
        #[arg(long)]
        scan: Option<PathBuf>,
        /// canonical-forks.txt (fork resolution).
        #[arg(long)]
        canonical: Option<PathBuf>,
        /// canonical-forks-oracle.txt (fork choice by stored RANDAO transitions; wins over --canonical).
        #[arg(long)]
        oracle: Option<PathBuf>,
        /// anchor.hex (genesisFilesRoot is read from it).
        #[arg(long)]
        anchor: Option<PathBuf>,
        /// Directory of day roster `.ce` files (spec repo `spec/data/rosters/`).
        #[arg(long)]
        rosters: Option<PathBuf>,
        /// Write RANDAO mixes for epochs FROM:TO (needs --scan and --anchor) to this file and exit.
        #[arg(long, num_args = 2, value_names = ["FILE", "FROM:TO"])]
        dump_mixes: Vec<String>,
        /// Body exports (`bodies-*.txt`): print the per-epoch vote tally (needs --scan, --anchor, --rosters).
        #[arg(long, num_args = 1..)]
        ffg_bodies: Vec<PathBuf>,
        /// With --ffg-bodies: replay the finality step against the stored 0c1a versions (`finality-records-all.txt`).
        #[arg(long)]
        finality_records: Option<PathBuf>,
        /// With --ffg-bodies: write the compact tally fixture (epoch lag0 lag8 active_total) to this file.
        #[arg(long)]
        tallies_out: Option<PathBuf>,
        /// With --ffg-bodies: replay LMD-GHOST at every fork inside the bodies, with votes in blocks up to WINDOW slots later.
        #[arg(long)]
        fork_window: Option<u64>,
        /// With --ffg-bodies: the checkpoint of epoch E is the last block with slot < 8E instead of <= 8E.
        #[arg(long)]
        exclusive: bool,
        /// Roster JSON (`/chain/roster` body) for the fallback probe.
        #[arg(long)]
        roster: Option<PathBuf>,
    },
    /// Run the spec repo's conformance vector pack (`spec/conformance/vectors/*.json`) against the Rust code.
    Conformance {
        /// Directory of vector files.
        #[arg(long, default_value = "testdata/conformance-vectors")]
        vectors: PathBuf,
        /// Directory with `state-full/` (state-live.txt, schedule-v1-v5.bin), for the vectors that read stored state.
        #[arg(long, default_value = "testdata")]
        testdata: PathBuf,
        /// Write the JSON result to this file.
        #[arg(long)]
        report: Option<PathBuf>,
    },
    /// Full chain: recover the roster of each UTC day with the BLS vote oracle, then BLS-check every vote against its day's roster.
    Fullchain {
        /// Body export, JSON lines (the concatenated `bodies-all` chunks).
        #[arg(long)]
        bodies: PathBuf,
        #[arg(long)]
        scan: PathBuf,
        #[arg(long, default_value = "testdata/consensus/anchor.hex")]
        anchor: PathBuf,
        #[arg(long, default_value = "testdata/consensus/registry-0c13.txt")]
        registry: PathBuf,
        #[arg(long, default_value = "testdata/consensus/roster-current-20784.json")]
        roster: PathBuf,
        #[arg(long, default_value = "testdata/consensus/rosters")]
        rosters: PathBuf,
        /// Day rosters file (`day n id,id,...`). Read as a cache when it exists, rewritten with the result.
        #[arg(long, default_value = "testdata/consensus/day-rosters.txt")]
        out: PathBuf,
        /// Search budget per day, in candidate rosters.
        #[arg(long, default_value_t = 3e6)]
        budget: f64,
        #[arg(long, default_value_t = 4)]
        threads: usize,
        /// Write the JSON report to this file as well.
        #[arg(long)]
        report: Option<PathBuf>,
        /// Do not search; only use the cache.
        #[arg(long)]
        no_search: bool,
    },
    /// Votes::apply structural rules (window, repeats, checkpoints, committee layout) over every vote of a body export.
    VotesApply {
        /// Body export, JSON lines (the concatenated `bodies-all` chunks).
        #[arg(long)]
        bodies: PathBuf,
        #[arg(long)]
        report: Option<PathBuf>,
    },
    /// BLS-verify the proposal signature and RANDAO reveal of every block in the body exports.
    BlsSweep {
        #[arg(long, num_args = 1..)]
        bodies: Vec<PathBuf>,
        #[arg(long, num_args = 1.., default_values = ["testdata/validator-pubkeys.txt"])]
        keys: Vec<PathBuf>,
        #[arg(long)]
        rosters: Option<PathBuf>,
        #[arg(long, default_value_t = 4)]
        threads: usize,
        #[arg(long)]
        report: Option<PathBuf>,
    },
    /// Recompute the state_root of the exported block from the stored state (spec state-root-verify.md update 5).
    StateRoot {
        #[arg(long, default_value = "testdata/state-full")]
        dir: PathBuf,
    },
    /// Derive the roster from 0c13/0c15 state (listed keys of candidates with weight > 0) and compare with 0c17.
    RosterDerive {
        #[arg(long, default_value = "testdata/state-full")]
        dir: PathBuf,
    },
    /// Replay the state snapshot plus every commit and recompute the state_root of each block.
    StateReplay {
        #[arg(long, default_value = "testdata/state-full")]
        dir: PathBuf,
    },
    /// Disk-backed state store (docs/MEMORY.md): replay the fixture into an in-memory and an on-disk store and compare the
    /// roots after every commit, or run only the disk store, or fill it with synthetic records; prints peak RSS.
    StateStore {
        #[arg(long, default_value = "testdata/state-full")]
        dir: PathBuf,
        /// Directory of the on-disk store (created; must be empty or new).
        #[arg(long)]
        store: PathBuf,
        /// Only the disk store (no in-memory twin, no per-commit comparison); roots at the end.
        #[arg(long)]
        disk_only: bool,
        /// Instead of the fixture: fill the store with N synthetic ~100-byte records.
        #[arg(long)]
        synthetic: Option<u64>,
        /// Memtable bytes before a checkpoint.
        #[arg(long, default_value_t = 32 << 20)]
        mem_limit: usize,
        /// LRU cache bytes.
        #[arg(long, default_value_t = 16 << 20)]
        cache: usize,
        /// Byte budget of the incremental trie-hash cache (0 = off: every root rehashes all leaves).
        #[arg(long, default_value_t = 16 << 20)]
        trie_cache: usize,
        /// With --disk-only: compute both roots after every Nth commit (0 = only at the end) and report the time.
        #[arg(long, default_value_t = 0)]
        root_every: usize,
    },
    /// Predict each block's state ops from its body and compare with the real commits.
    StatePredict {
        #[arg(long, default_value = "testdata/state-full")]
        dir: PathBuf,
        /// Body exports (JSON lines or .gz) covering 37415..38240.
        #[arg(long, required = true)]
        bodies: Vec<PathBuf>,
        #[arg(long, default_value = "testdata/consensus/day-rosters.txt")]
        rosters: PathBuf,
    },
    /// Check the settlement per-key amounts (SETTLEMENT.md) against the state commits.
    SettleCheck {
        #[arg(long, default_value = "testdata/state-full")]
        dir: PathBuf,
    },
    /// Local dashboard (read-only web page on 127.0.0.1): per-block results, spec coverage, consensus progress.
    Dashboard {
        #[arg(long, default_value = "testdata/blocks-dump.txt")]
        blocks: PathBuf,
        #[arg(long, default_value = "testdata/node-json.txt")]
        api: PathBuf,
        #[arg(long, default_value = "testdata/validator-pubkeys.txt")]
        pubkeys: PathBuf,
        /// Consensus inputs (see `consensus`).
        #[arg(long)]
        scan: Option<PathBuf>,
        #[arg(long)]
        roster: Option<PathBuf>,
        #[arg(long)]
        rosters: Option<PathBuf>,
        #[arg(long)]
        anchor: Option<PathBuf>,
        #[arg(long)]
        canonical: Option<PathBuf>,
        #[arg(long, default_value_t = 6529)]
        port: u16,
    },
    /// Read-only, non-voting follower peer over Tor (docs/FOLLOWER.md). Needs `--features live`. Signs and sends nothing
    /// except chain-status and chain-blocks requests; never touches the official validator or its folders.
    Follow {
        /// SOCKS5 address of the follower's OWN Tor (loopback, not 9050 or 9150).
        #[arg(long)]
        socks: std::net::SocketAddr,
        /// Local file with one `/onion3/<host>:6529` multiaddr per line. Keep it outside any git repository.
        #[arg(long)]
        peers: PathBuf,
        /// The follower's own data directory (default ~/.meme-follower); never the validator folder.
        #[arg(long)]
        data_dir: Option<PathBuf>,
        /// Validator public keys, `key_id pubkey48` per line (for the BLS check; unknown proposers are stored as unsigned).
        #[arg(long)]
        pubkeys: Option<PathBuf>,
        /// identify (dial and compare protocols) | status | blocks (one by-range request) | follow (polling loop).
        #[arg(long, default_value = "identify")]
        stage: String,
        /// Passively log the three chain gossip topics. Every message is reported Ignore. Off by default.
        #[arg(long)]
        gossip: bool,
        /// First height for the blocks stage, or for an empty store (default: a window ending at the peer's head).
        #[arg(long)]
        start_height: Option<u64>,
        /// Blocks per request, 1..=64.
        #[arg(long, default_value_t = 16)]
        count: u16,
        /// Seconds between status polls in the follow stage (minimum 30).
        #[arg(long, default_value_t = 30)]
        poll_secs: u64,
        /// Stop the follow stage after this many polls (default: run until Ctrl-C).
        #[arg(long)]
        max_polls: Option<u64>,
        /// Keep one libp2p identity in <data-dir>/p2p/identity.key instead of a fresh one per start.
        #[arg(long)]
        keep_identity: bool,
    },
    /// Meme Watcher (light mode, docs/LIGHT-MODE.md): follows the chain read-only over Tor and verifies every new block as it
    /// arrives; persists blocks, headers and a checkpoint and resumes after a restart. Needs `--features live`. Never votes,
    /// signs, publishes or serves.
    #[command(alias = "light")]
    Watcher {
        /// SOCKS5 address of the watcher's OWN Tor (loopback, not 9050 or 9150).
        #[arg(long, default_value = "127.0.0.1:9250")]
        socks: std::net::SocketAddr,
        /// Local file with one `/onion3/<host>:6529` multiaddr per line. Keep it outside any git repository.
        #[arg(long)]
        peers: PathBuf,
        /// The watcher's own data directory (default ~/.meme-watcher); never the validator folder.
        #[arg(long)]
        data_dir: Option<PathBuf>,
        /// Blocks per request, 1..=64.
        #[arg(long, default_value_t = 16)]
        count: u16,
        /// Seconds between status polls (minimum 30).
        #[arg(long, default_value_t = 30)]
        poll_secs: u64,
        /// Pause between catch-up requests in milliseconds (minimum 1000 except against the loopback benchmark peer).
        #[arg(long, default_value_t = 2000)]
        catchup_pace_ms: u64,
        /// Stop after this many polls (default: run until Ctrl-C).
        #[arg(long)]
        max_polls: Option<u64>,
        /// Serve the status JSON on 127.0.0.1:PORT (loopback only). Always written to <data-dir>/light/status.json too.
        #[arg(long)]
        status_port: Option<u16>,
        /// Accepted blocks between checkpoints.
        #[arg(long, default_value_t = 256)]
        checkpoint_every: u64,
        /// Directory with a state snapshot and commit log for the state-root check (read only).
        #[arg(long)]
        state_dir: Option<PathBuf>,
        /// Opt in to the executor level: a directory written by `meme-node execute --save-resume`. Every accepted block is then executed over that
        /// pre-state and its state root compared with the header's (reported under `light.exec`, separate from the other checks; docs/LIGHT-MODE.md).
        #[arg(long)]
        exec_dir: Option<PathBuf>,
        /// Do not subscribe to the chain-block gossip topic (range requests only).
        #[arg(long)]
        no_gossip: bool,
    },
    /// Offline replay of the archived chain (spec `spec/data`) through the Meme Watcher verifier, no network; prints status and
    /// peak RSS. For measurements and tests.
    LightReplay {
        #[arg(long)]
        data: PathBuf,
        #[arg(long)]
        out: PathBuf,
        /// Stop before this height.
        #[arg(long)]
        limit: Option<u64>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        /// Executor level (see `watcher --exec-dir`).
        #[arg(long)]
        exec_dir: Option<PathBuf>,
    },
    /// Run every VERIFIER.md check that has Rust code over the archived chain data and print one table.
    VerifyAll {
        /// The spec repo's `spec/data` directory (headers, bodies-all/*.gz, rosters, canonical chain, anchor, ...).
        #[arg(long)]
        data: PathBuf,
        /// State fixtures (snapshot, commit log, beside); missing files fall back to <data>/state-full, then testdata/state-full.
        #[arg(long)]
        sf: Option<PathBuf>,
        /// JSON report file.
        #[arg(long)]
        report: Option<PathBuf>,
        /// Only these check ids, comma separated (e.g. B1,B2,C10).
        #[arg(long, value_delimiter = ',')]
        only: Vec<String>,
        #[arg(long, default_value_t = 4)]
        threads: usize,
    },
    /// Derive the TDH of days 20764..20785 from the raw Ethereum logs in the archive (no network) and compare with the on-chain cycle records
    /// and the committed account-weight tables.
    TdhDerive {
        /// The spec repo's `spec/data` directory (eth-logs-*.jsonl.gz, cycles.json, tdh-account-weights-*.json, bodies-all/).
        #[arg(long)]
        data: PathBuf,
    },
    /// Make a bare state snapshot (6529STATE1, plain or gzip) seedable for the Meme Watcher's executor level: writes `<kept>/<height>/state.snap.gz` and
    /// `exec-resume.json` (Beside accumulators, rosters and the root of the snapshot's block, rebuilt from the chain export). Reads only; never touches the
    /// snapshot's source.
    SeedKept {
        /// The folder `execute --data` reads (canonical-chain.txt and bodies-all/).
        #[arg(long)]
        data: PathBuf,
        /// The bare snapshot file (for example one of ~/.meme-watcher/kept-snapshots).
        #[arg(long)]
        snapshot: PathBuf,
        /// Where to write the seedable copy (default: the watcher's kept-snapshots folder, ~/.meme-watcher/kept-snapshots).
        #[arg(long)]
        kept: PathBuf,
        /// `exec-resume.json` files of other executor runs (repeatable) that hold the day rosters the data folder lacks; a day is used only when its key count
        /// and total weight equal the snapshot's own 0c17 record.
        #[arg(long = "rosters-from")]
        rosters_from: Vec<PathBuf>,
        /// The validator's chain folder (read only; only `lists/roster/` is opened): day rosters for the days the snapshot has a 0c17 record for and nothing
        /// else supplied, taken from the roster files whose root, key count and total weight equal that record.
        #[arg(long = "rosters-from-chain")]
        rosters_from_chain: Option<PathBuf>,
    },
    /// Offline repair for a Meme Watcher stuck on a fork at its tip with no verifier checkpoint below it (log: "no in-memory checkpoint at or below height"):
    /// replays the canonical blocks 0..=`to` of the chain export through a throw-away light node and writes `<light>/ring/<to>.json`. Run it with the watcher
    /// stopped, then restart the watcher: it goes back to `to` and re-verifies the network's branch from there. Needs block 0 and every body up to `to`.
    LightRing {
        /// The folder `execute --data` reads (canonical-chain.txt and bodies-all/).
        #[arg(long)]
        data: PathBuf,
        /// The watcher's light folder (~/.meme-watcher/light).
        #[arg(long)]
        light: PathBuf,
        /// Height to rebuild the verifier state at (a block of the export below the stuck tip, for example 55057).
        #[arg(long)]
        to: u64,
    },
    /// Diagnostic: compare the write set the executor dumped for one block (`EXEC_OPS_DUMP_H=<height>`, a JSON-lines file of [key_hex, value_hex|null]) with the rows of
    /// a state snapshot taken after it. Per op: `same` (the snapshot row equals the written value), `DIFFERENT`, `absent` (no such row) or `deleted-ok`. A row a later block
    /// rewrote shows as DIFFERENT with no meaning; rows only this block touches (a new account's 0109, nonces, markers) are decisive. Prints numbers and key tags only.
    OpsVsSnapshot {
        #[arg(long)]
        ops: PathBuf,
        /// A 6529STATE1 snapshot file, plain or gzip.
        #[arg(long)]
        snapshot: PathBuf,
    },
    /// The rule-6 identity import from the "Identities v1" file (docs/EXECUTOR.md update 15p): check the file against the schedule's importFileHash, run the 137 import
    /// calls offline and, given a state snapshot taken after them, report per family how many derived identity rows the snapshot holds equal / different / missing
    /// (height words masked). Prints counts and hashes only: never a row, a wallet, a handle or a rating. The file is private; it is only read.
    IdentitiesCheck {
        /// The Identities v1 file (default: $MEME_IDENTITIES_FILE, then ~/.meme-watcher/genesis/identities).
        #[arg(long)]
        file: Option<PathBuf>,
        /// A 6529STATE1 snapshot file, plain or gzip (for example ~/.meme-watcher/kept-snapshots/47659/state.snap.gz).
        #[arg(long)]
        snapshot: Option<PathBuf>,
        /// Cut the file out of an official release binary (read only, never run): finds the copy by its magic bytes, length and keccak256 (the schedule's hash),
        /// writes it to --out (mode 600; refused inside a git repository or over an existing file) and then checks it.
        #[arg(long, requires = "out")]
        extract_from: Option<PathBuf>,
        /// Where --extract-from writes the file (for example ~/.meme-watcher/genesis/identities).
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// The rule-7 waves import (kind 2) from the "Waves v1" file (docs/EXECUTOR.md update 15r): check the file against the schedule's wavesImportFileHash (rule param 0x0660),
    /// run the import calls offline and, given a state snapshot taken after them, report per family how many derived rows the snapshot holds equal / different / missing
    /// (height words masked). With --extract-from it first cuts the file out of an official release binary (read only, never run). Prints counts and hashes only: never a
    /// row. The file is private; it is only read, and never written inside a git repository.
    WavesCheck {
        /// The Waves v1 file (default: $MEME_WAVES_FILE, then ~/.meme-watcher/genesis/waves).
        #[arg(long)]
        file: Option<PathBuf>,
        /// A 6529STATE1 snapshot file, plain or gzip (for example ~/.meme-watcher/kept-snapshots/47659/state.snap.gz).
        #[arg(long)]
        snapshot: Option<PathBuf>,
        /// Cut the file out of an official release binary (read only, never run): finds the copy by its magic bytes `41 1d 00 01`, its length and its keccak256 (the schedule's
        /// hash), writes it to --out (mode 600; refused inside a git repository or over an existing file) and then checks it.
        #[arg(long, requires = "out")]
        extract_from: Option<PathBuf>,
        /// Where --extract-from writes the file (for example ~/.meme-watcher/genesis/waves).
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Rule 13's handle corrections file (the private "Handle fixes v1" file, 52 bytes, one entry; the schedule names it by keccak256): check it, or with --extract-from cut it out of an
    /// official release binary (read only, never run) into ~/.meme-watcher/genesis/handleFixes-<hash> (mode 600; refused inside a git repository or over an existing file). Prints the hash and
    /// the entry count, never an entry.
    HandleFixesCheck {
        /// The file to check (default: $MEME_HANDLE_FIXES_FILE, then ~/.meme-watcher/genesis/handleFixes-<hash>).
        #[arg(long)]
        file: Option<PathBuf>,
        /// The official release binary to cut it from (the installed app's `validator` file; 0.31.6 or later).
        #[arg(long)]
        extract_from: Option<PathBuf>,
        /// Where --extract-from writes it (default ~/.meme-watcher/genesis/handleFixes-<hash>).
        #[arg(long, requires = "extract_from")]
        out: Option<PathBuf>,
    },
    /// Chain follower that re-executes blocks (docs/EXECUTOR.md): snapshot 37414 into an on-disk state, then derive and apply the writes of every
    /// block and compare the incrementally computed state root with the header's, block by block. Stops at the first divergence.
    Execute {
        /// The spec repo's `spec/data` directory.
        #[arg(long)]
        data: PathBuf,
        /// New directory for the on-disk state.
        #[arg(long)]
        state_dir: PathBuf,
        /// State fixtures (snapshot, commit log); falls back to <data>/state-full, then testdata/state-full.
        #[arg(long)]
        sf: Option<PathBuf>,
        /// Height of the snapshot to start from (execution starts at the next block).
        #[arg(long, default_value_t = 37414)]
        from: u64,
        #[arg(long, default_value_t = 38240)]
        to: u64,
        /// JSON report file.
        #[arg(long)]
        report: Option<PathBuf>,
        /// Per-block trace (gzip TSV: heights, header and computed state_root, match, write-set size and per-family counts).
        #[arg(long)]
        trace: Option<PathBuf>,
        /// Print one line per block.
        #[arg(short, long)]
        verbose: bool,
        /// Take no input from the real commits (the run must then stop at the first block that needs a borrowed input).
        #[arg(long)]
        no_borrowed: bool,
        /// Write `exec-resume.json` into --state-dir when the run ends consistent (every block matched, or it stopped before a block it cannot execute), so
        /// `meme-node watcher --exec-dir DIR` can continue from there (docs/LIGHT-MODE.md, executor-verified level). Stays local: the store may hold identity records.
        #[arg(long)]
        save_resume: bool,
        /// Start from this snapshot file (6529STATE1, plain or gzip; local use only, never commit it) instead of the 37414 snapshot; the first block executed is its height + 1.
        #[arg(long)]
        snapshot: Option<PathBuf>,
        /// Who pays the fee of a principal-bound tx (STATE-TRANSITION V48.6): `signer` (0.27.1: the signer wallet), `anchor` (0.29.0 fee-cover layer: the principal's
        /// anchor wallet) `waves` (V51.2: the signer pays if its kind-1 funds cover the fee, else the anchor) or `by-rule` (default: anchor at rule 7 and above, signer below). On a divergence in a 0901 key the report says whether the holder is the signer or the anchor.
        #[arg(long, default_value = "by-rule", value_parser = parse_fee_cover)]
        fee_cover: meme_node::tx_exec::FeeCover,
        /// Model guesses for steps the spec has not decoded (diagnostic): comma list of `lanes-used`, `spend-grant`, `roll-no-jobs`, `roll-apply-slips` (not in `all`), `all`. Default none: such a tx stops with `unsupported:`.
        #[arg(long, default_value = "none", value_parser = parse_guess)]
        guess: meme_node::tx_exec::Guess,
    },
    /// State execution, sync, networking, proposing and voting. Not implemented yet.
    /// Show, check or seal the fork schedule (docs/FORK-SCHEDULE.md): the 0.27.1 Ethereum fork table and rule schedule, as a data file.
    ForkSchedule {
        /// Schedule file to use instead of MEME_FORK_SCHEDULE / the embedded default (it must extend the shipped one).
        #[arg(long)]
        file: Option<PathBuf>,
        /// Look up the beacon fork and the rule at this Ethereum beacon epoch (beacon) or 6529 slot (rule).
        #[arg(long)]
        epoch: Option<u64>,
        #[arg(long)]
        slot: Option<u64>,
        /// Day number (days since the Unix epoch, 20833 = 2027-01-15).
        #[arg(long)]
        day: Option<u64>,
        /// Recompute the checksum of this hand-edited schedule file in place, after validating it and checking it extends the shipped one.
        #[arg(long)]
        seal: Option<PathBuf>,
    },
    Full,
}

/// Numbers-only view of a differing row (docs/EXECUTOR.md 14zp): the 4-byte words (offset from the value start) where the written and the snapshot value differ, at most 8, hex, plus the u128
/// words of 16 bytes at offset 4 + 16 k that differ as decimals (amounts: 0901 / 0916 / 0902 / 0920 entries). Never a key.
fn word_diff(w: &[u8], r: &[u8]) -> String {
    let mut out = String::new();
    let n = w.len().min(r.len());
    let words: Vec<String> = (0..n / 4).filter(|i| w[i * 4..i * 4 + 4] != r[i * 4..i * 4 + 4]).take(8).map(|i| format!("{}:{}/{}", i * 4, hex::encode(&w[i * 4..i * 4 + 4]), hex::encode(&r[i * 4..i * 4 + 4]))).collect();
    if !words.is_empty() {
        out.push_str(&format!("; differing words offset:written/snapshot {}", words.join(" ")));
    }
    let amts: Vec<String> = (0..(n.saturating_sub(4)) / 16).filter(|k| w[4 + k * 16..20 + k * 16] != r[4 + k * 16..20 + k * 16]).take(6).map(|k| format!("u128@{}:{}/{}", 4 + k * 16, u128::from_be_bytes(w[4 + k * 16..20 + k * 16].try_into().unwrap()), u128::from_be_bytes(r[4 + k * 16..20 + k * 16].try_into().unwrap()))).collect();
    if !amts.is_empty() && w.len() == r.len() {
        out.push_str(&format!("; u128 words {}", amts.join(" ")));
    }
    out
}

fn main() -> Result<ExitCode> {
    match Cli::parse().mode {
        Mode::Verify { blocks, seg, heights, api, pubkeys, rosters, bls, verbose, json } => {
            let api = if api.exists() { Some(data::Api::load(&api)?) } else { None };
            let mut pk = data::load_pubkeys(&pubkeys)?;
            if let Some(d) = rosters {
                for (k, v) in meme_node::consensus::roster::pubkeys_from_dir(&d)? {
                    pk.entry(k).or_insert(v);
                }
            }
            let report = {
                let range = match &heights { Some(h) => { let (a, b) = h.split_once(':').ok_or_else(|| anyhow::anyhow!("--heights is FIRST:LAST"))?; Some((a.parse()?, b.parse()?)) } None => None };
                match seg {
                    Some(dir) => verify::verify(&data::SegDir { dir, range }, api.as_ref(), &pk, &verify::Options { bls, ..Default::default() })?,
                    None => verify::verify(&data::DumpFile(blocks), api.as_ref(), &pk, &verify::Options { bls, ..Default::default() })?,
                }
            };
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                report.print(verbose);
            }
            Ok(if report.failed() == 0 { ExitCode::SUCCESS } else { ExitCode::FAILURE })
        }
        Mode::Follow { socks, peers, data_dir, pubkeys, stage, gossip, start_height, count, poll_secs, max_polls, keep_identity } => {
            #[cfg(not(feature = "live"))]
            {
                let _ = (socks, peers, data_dir, pubkeys, stage, gossip, start_height, count, poll_secs, max_polls, keep_identity);
                anyhow::bail!("`follow` is not compiled in: rebuild with `cargo build --release --features live` (docs/FOLLOWER.md)");
            }
            #[cfg(feature = "live")]
            {
                use meme_node::follower::live::run::{run, Config, Stage};
                let data_dir = match data_dir {
                    Some(d) => d,
                    None => PathBuf::from(std::env::var("HOME").map_err(|_| anyhow::anyhow!("no HOME: pass --data-dir"))?).join(".meme-follower"),
                };
                let mut cfg = Config::new(socks, peers, data_dir);
                cfg.pubkeys = pubkeys;
                cfg.stage = stage.parse::<Stage>().map_err(|e| anyhow::anyhow!(e))?;
                cfg.gossip = gossip;
                cfg.start_height = start_height;
                cfg.count = count;
                cfg.poll_secs = poll_secs;
                cfg.max_polls = max_polls;
                cfg.keep_identity = keep_identity;
                let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
                let sum = rt.block_on(run(cfg))?;
                println!("{sum:?}");
                Ok(ExitCode::SUCCESS)
            }
        }
        Mode::Watcher { socks, peers, data_dir, count, poll_secs, catchup_pace_ms, max_polls, status_port, checkpoint_every, state_dir, exec_dir, no_gossip } => {
            #[cfg(not(feature = "live"))]
            {
                let _ = (socks, peers, data_dir, count, poll_secs, catchup_pace_ms, max_polls, status_port, checkpoint_every, state_dir, exec_dir, no_gossip);
                anyhow::bail!("`watcher` is not compiled in: rebuild with `cargo build --release --features live` (docs/LIGHT-MODE.md)");
            }
            #[cfg(feature = "live")]
            {
                use meme_node::follower::live::run::{run, Config, Stage};
                let data_dir = match data_dir {
                    Some(d) => d,
                    None => PathBuf::from(std::env::var("HOME").map_err(|_| anyhow::anyhow!("no HOME: pass --data-dir"))?).join(".meme-watcher"),
                };
                let mut cfg = Config::new(socks, peers, data_dir);
                cfg.stage = Stage::Follow;
                cfg.gossip = !no_gossip;
                cfg.count = count;
                cfg.poll_secs = poll_secs;
                cfg.max_polls = max_polls;
                cfg.status_port = status_port;
                cfg.catchup_pace = std::time::Duration::from_millis(catchup_pace_ms);
                cfg.light = Some(meme_node::light::NodeCfg { checkpoint_every, state_dir, exec_dir, ..Default::default() });
                if std::env::var("MEME_BENCH_FAST").is_ok() {
                    cfg.poll_floor_secs = 0;
                }
                let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
                let sum = rt.block_on(run(cfg))?;
                println!("{sum:?}");
                Ok(ExitCode::SUCCESS)
            }
        }
        Mode::LightReplay { data, out, limit, state_dir, exec_dir } => {
            use meme_node::follower::blocks::BlockMessage;
            use meme_node::light::{archive, LightNode, NodeCfg};
            std::fs::create_dir_all(&out)?;
            let mut node = LightNode::open(&out, NodeCfg { state_dir, exec_dir, ..Default::default() })?;
            let t0 = std::time::Instant::now();
            let mut n = 0u64;
            let lim = limit.unwrap_or(u64::MAX);
            archive::for_each_canonical(&data, |h, raw| {
                if h >= lim {
                    return Ok(());
                }
                let m = BlockMessage::parse(&raw)?;
                node.on_chain_block(&m, &raw);
                n += 1;
                if n % 5000 == 0 {
                    eprintln!("{}", node.status_line());
                }
                Ok(())
            })?;
            node.checkpoint()?;
            for l in node.drain_log().iter().rev().take(20) {
                eprintln!("{l}");
            }
            let secs = t0.elapsed().as_secs_f64();
            println!("{}", node.write_status());
            println!("replayed {n} blocks in {secs:.1} s = {:.0} blocks/s; peak RSS {} kB", n as f64 / secs, meme_node::light::status::peak_rss_kb().unwrap_or(0));
            Ok(ExitCode::SUCCESS)
        }
        Mode::StateRoot { dir } => {
            let r = meme_node::state::verify_dir(&dir)?;
            println!("height {} slot {}: tree1 {} leaves, tree2 {} leaves", r.height, r.slot, r.tree1_leaves, r.tree2_leaves);
            println!("computed 0x{}\nheader   0x{}\n{}", hex::encode(r.computed), hex::encode(r.header), if r.ok { "MATCH" } else { "NO MATCH" });
            Ok(if r.ok { ExitCode::SUCCESS } else { ExitCode::FAILURE })
        }
        Mode::RosterDerive { dir } => {
            let mut ok = true;
            for d in meme_node::roster_derive::derive(&dir)? {
                let (n, a, w) = d.stored.unwrap();
                let m = n as usize == d.keys && a as usize == d.accounts && w == d.w;
                // only the newest stored roster is comparable with the live candidate list
                println!("0c17 day {}: stored N {} accounts {} W {} | derived N {} accounts {} W {} (zero-weight candidates {}) {}", d.day, n, a, w, d.keys, d.accounts, d.w, d.zero_weight_candidates, if m { "MATCH" } else { "-" });
                if d.day == 20785 { ok &= m; }
            }
            // lease pass, lapse queue and the 22:00 fix, replayed over every commit of the export
            let rosters = meme_node::consensus::rosterfit::rosters_from_text(&std::fs::read_to_string("testdata/consensus/day-rosters.txt")?)?;
            let r = meme_node::roster_derive::fix_report(&dir, &rosters)?;
            println!("{}", serde_json::to_string_pretty(&r)?);
            ok &= r["fix_commits"] == 1 && r["fix_ops_predicted"] == r["fix_ops_matched"] && r["fix_family_ops_not_predicted"] == 0 && r["other_commits_with_fix_family_writes"] == 0;
            Ok(if ok { ExitCode::SUCCESS } else { ExitCode::FAILURE })
        }
        Mode::StateStore { dir, store, disk_only, synthetic, mem_limit, cache, trie_cache, root_every } => {
            use meme_node::diskstate as ds;
            let cfg = ds::DiskCfg { mem_limit, cache_bytes: cache, max_segs: 4, fsync: false, trie_cache_bytes: trie_cache };
            let ok = if let Some(n) = synthetic {
                let r = ds::synthetic(&store, n, cfg)?;
                println!("{r:?}");
                true
            } else if disk_only {
                let (n, (a, g)) = ds::replay_disk_only(&dir, &store, cfg, root_every)?;
                println!("disk only: {n} commits; app root 0x{} ({} leaves), registration root 0x{} ({} leaves)", hex::encode(a.0), a.1, hex::encode(g.0), g.1);
                true
            } else {
                let r = ds::compare_replay(&dir, &store, cfg)?;
                println!("{r:?}");
                r.root_matches == r.commits && r.final_records_equal
            };
            println!("peak RSS {} kB", ds::peak_rss_kb().unwrap_or(0));
            Ok(if ok { ExitCode::SUCCESS } else { ExitCode::FAILURE })
        }
        Mode::StateReplay { dir } => {
            let r = meme_node::state::replay(&dir)?;
            println!("replayed to height {}: {} blocks recomputed; {} with a stored header, {} match; {} computed without header; ambiguous beside {}; skipped {:?}; fail heights (first 20) {:?}", r.last_height, r.blocks, r.with_header, r.matched, r.no_header_computed, r.ambiguous_beside, r.skipped_no_beside, &r.fail_heights[..r.fail_heights.len().min(20)]);
            Ok(if r.matched == r.with_header && r.with_header > 0 { ExitCode::SUCCESS } else { ExitCode::FAILURE })
        }
        Mode::StatePredict { dir, bodies, rosters } => {
            let r = meme_node::consensus::rosterfit::rosters_from_text(&std::fs::read_to_string(rosters)?)?;
            let rj: serde_json::Value = serde_json::from_str(&std::fs::read_to_string("testdata/consensus/roster-current-20784.json")?)?;
            let w: std::collections::BTreeMap<[u8; 32], u64> = rj["keys"].as_array().into_iter().flatten().filter_map(|k| Some((meme_node::hash::unhex32(k["key_id"].as_str()?).ok()?, k["weight"].as_str()?.parse().ok()?))).collect();
            let act: std::collections::BTreeMap<[u8; 32], u64> = rj["keys"].as_array().into_iter().flatten().filter_map(|k| Some((meme_node::hash::unhex32(k["key_id"].as_str()?).ok()?, if k["active"].as_bool()? { k["weight"].as_str()?.parse().ok()? } else { 0 }))).collect();
            let st = meme_node::state_predict::run(&dir, &bodies, &r, &w, &act)?;
            println!("{}", serde_json::to_string_pretty(&st)?);
            Ok(ExitCode::SUCCESS)
        }
        Mode::SettleCheck { dir } => {
            let r = meme_node::settle::check(&dir)?;
            println!("{}", serde_json::to_string_pretty(&r)?);
            Ok(ExitCode::SUCCESS)
        }
        Mode::VotesApply { bodies, report } => {
            let r = meme_node::votes_check::run(&bodies)?;
            let txt = serde_json::to_string_pretty(&r)?;
            println!("{txt}");
            if let Some(p) = report {
                std::fs::write(p, txt)?;
            }
            Ok(if r["blocks_violating"] == 0 { ExitCode::SUCCESS } else { ExitCode::FAILURE })
        }
        Mode::BlsSweep { bodies, keys, rosters, threads, report } => {
            let r = meme_node::bls_sweep::run(&bodies, &keys, rosters.as_deref(), threads)?;
            println!("blocks {} genesis-skipped {} sig_ok {} randao_ok {} no_key {} sig_fail {} randao_fail {}", r.blocks, r.skipped_genesis, r.sig_ok, r.randao_ok, r.no_key, r.sig_fail.len(), r.randao_fail.len());
            if let Some(p) = report { std::fs::write(p, serde_json::to_string_pretty(&r)?)?; }
            Ok(ExitCode::SUCCESS)
        }
        Mode::Fullchain { bodies, scan, anchor, registry, roster, rosters, out, budget, threads, report, no_search } => {
            let r = meme_node::consensus::rosterfit::run(&bodies, &scan, &anchor, &registry, &roster, &rosters, &out, budget, threads, no_search, None)?;
            if let Some(p) = report { std::fs::write(p, serde_json::to_string(&r)?)?; }
            println!("{}", serde_json::to_string_pretty(&r)?);
            Ok(ExitCode::SUCCESS)
        }
        Mode::Consensus { api, blocks, scan, canonical, oracle, anchor, rosters, roster, dump_mixes, ffg_bodies, finality_records, tallies_out, fork_window, exclusive } => {
            if let [file, range] = &dump_mixes[..] {
                let (a, b) = range.split_once(':').ok_or_else(|| anyhow::anyhow!("range is FROM:TO"))?;
                let i = meme_node::consensus::report::Inputs { blocks, api, scan, canonical, oracle, anchor, rosters, roster, day: 0 };
                std::fs::write(file, meme_node::consensus::report::dump_mixes(&i, a.parse()?, b.parse()?)?)?;
                return Ok(ExitCode::SUCCESS);
            }
            if !ffg_bodies.is_empty() {
                let i = meme_node::consensus::report::Inputs { blocks, api, scan, canonical, oracle, anchor, rosters, roster, day: 0 };
                if let Some(w) = fork_window {
                    let r = meme_node::consensus::report::fork_check(&i, &ffg_bodies, w)?;
                    println!("LMD-GHOST over {} forks: canonical child chosen {} times; {} forks had votes for a child, {} of those agree", r.forks, r.agree, r.decided_by_votes, r.agree_decided);
                    for d in r.disagree.iter().take(20) { println!("  {d}"); }
                    return Ok(ExitCode::SUCCESS);
                }
                if let Some(out) = &tallies_out {
                    let t = meme_node::consensus::report::ffg_tally(&i, &ffg_bodies, true)?;
                    std::fs::write(out, meme_node::consensus::ffg::tallies_to_text(&t))?;
                    return Ok(ExitCode::SUCCESS);
                }
                if let Some(rec) = &finality_records {
                    let rp = meme_node::consensus::report::ffg_replay(&i, &ffg_bodies, rec)?;
                    println!("finality replay: {} of {} steps match the stored records; B tally equals the stored last B for {} of {} epoch groups", rp.matched, rp.steps, rp.versions_consistent, rp.versions_checked);
                    for m in &rp.mismatches { println!("  {m}"); }
                    return Ok(if rp.matched == rp.steps { ExitCode::SUCCESS } else { ExitCode::FAILURE });
                }
                for t in meme_node::consensus::report::ffg_tally(&i, &ffg_bodies, !exclusive)? {
                    println!("epoch {} votes {:>3} wrong_target {:>3} voters {:>3} weight {}/{} = {:.3} {}", t.epoch, t.votes, t.wrong_target, t.voters, t.weight, t.total, t.ratio, if t.justified { "JUSTIFIED" } else { "" });
                    eprintln!("bitmap {} {}", t.epoch, t.bitmap);
                    eprintln!("lag {} {}", t.epoch, t.weight_lag.iter().map(|x| x.to_string()).collect::<Vec<_>>().join(" "));
                }
                return Ok(ExitCode::SUCCESS);
            }
            let v = meme_node::consensus::report::run(&meme_node::consensus::report::Inputs { blocks, api, scan, canonical, oracle, anchor, rosters, roster, day: 0 }.with_fixture_defaults())?;
            if v["mode"] == "model" {
                let s = &v["summary"];
                println!("{} canonical headers ({} fork rows dropped), {} day rosters", v["headers"], v["dropped_fork_rows"], v["rosters"]);
                println!("proposer model (rules 1 and 2, day-{} roster): {} of {} blocks predicted", meme_node::consensus::model::PROVEN_ROSTER_DAY, s["matched"], s["scored"]);
                let o = &v["open_days"];
                println!("rule 3 and later with the same roster: {} of {} (expected to miss: roster in force or the voter-window filter changed)", o["matched"], o["scored"]);
                for d in o["by_day"].as_array().into_iter().flatten() {
                    println!("  rule {}: {} / {}", d[0], d[1], d[2]);
                }
            } else if v["available"] == true {
                println!("{} headers, roster of {} seats (fallback probe; pass --scan --anchor --rosters for the model)", v["headers"], v["roster"]);
                for h in v["hypotheses"].as_array().into_iter().flatten() {
                    println!("{:>5}/{:<5} {}", h["matches"], h["total"], h["name"].as_str().unwrap_or(""));
                }
            } else {
                println!("no roster data");
            }
            Ok(ExitCode::SUCCESS)
        }
        Mode::Dashboard { blocks, api, pubkeys, scan, roster, rosters, anchor, canonical, port } => {
            let consensus = meme_node::consensus::report::Inputs { blocks: blocks.clone(), api: api.clone(), scan, canonical, oracle: None, anchor, rosters, roster, day: 0 }.with_fixture_defaults();
            meme_node::dashboard::serve(meme_node::dashboard::Config { blocks, api, pubkeys, consensus, port, product: "meme-node", home: None })?;
            Ok(ExitCode::SUCCESS)
        }
        Mode::Conformance { vectors, testdata, report } => {
            let r = meme_node::conformance::run(&meme_node::conformance::Opts { vectors, testdata })?;
            r.print();
            if let Some(p) = report {
                std::fs::write(&p, serde_json::to_string_pretty(&r)? + "\n")?;
            }
            Ok(if r.totals.fail == 0 { ExitCode::SUCCESS } else { ExitCode::FAILURE })
        }
        Mode::VerifyAll { data, sf, report, only, threads } => {
            let r = meme_node::verify_all::run(&meme_node::verify_all::Opts { data, sf, only, threads, report })?;
            r.print();
            Ok(if r.ok() { ExitCode::SUCCESS } else { ExitCode::FAILURE })
        }
        Mode::TdhDerive { data } => {
            let t0 = std::time::Instant::now();
            let d = meme_node::tdh_derive::derive_all(&data)?;
            println!("{} logs read; {} days derived", d.log_count, d.days.len());
            let mut bad = 0;
            for x in &d.days {
                let m = x.mismatches();
                bad += (!m.is_empty()) as u32;
                println!("day {} {} logs {} wallets {} identities {} total_tdh claim_max {:?} {}", x.expect.day, x.history_count, x.commit.wallet_count, x.commit.identity_count, x.commit.total_tdh, x.claim, if m.is_empty() { "PASS (history_count, counts, total_tdh, wallet/token/cycle root equal)".to_string() } else { format!("FAIL {m:?}") });
            }
            let c = meme_node::tdh_derive::check_tables(&d, &data)?;
            println!("tables: {}/{} days equal over {} accounts; {:?}", c.equal_days, c.days, c.accounts, c.failures);
            let o = meme_node::eth_offline::run_all(&data, &d);
            let s = meme_node::eth_offline::summarize(&d, &o);
            println!("history_root: {} {}", if s.history_ok { "PASS" } else { "FAIL" }, s.history);
            println!("floors: {} {}", if s.floors_ok { "PASS" } else { "FAIL" }, s.floors);
            println!("totalMax: {}", s.claims);
            println!("bundle (checkable half): {} {}", if s.bundle_checkable_ok { "PASS" } else { "FAIL" }, s.bundle);
            println!("{:.1} s", t0.elapsed().as_secs_f64());
            Ok(if bad == 0 && c.equal_days == c.days && (d.bounds.is_none() || (s.history_ok && s.floors_ok)) { ExitCode::SUCCESS } else { ExitCode::FAILURE })
        }
        Mode::IdentitiesCheck { file, snapshot, extract_from, out } => {
            let mut file = file;
            if let (Some(bin), Some(out)) = (extract_from, out) {
                match meme_node::import_file::extract(&bin, &out, &meme_node::predict_import::FILE_HASH) {
                    Ok((at, n, copies)) => println!("extracted {n} bytes from offset {at} of the binary ({copies} copy/copies with the schedule's hash); written to {} (mode 600)", out.display()),
                    Err(e) => {
                        eprintln!("identities-check: {e:#}");
                        return Ok(ExitCode::from(1));
                    }
                }
                file = Some(out);
            }
            let file = file.or_else(|| {
                let home = std::env::var_os("HOME").map(PathBuf::from).unwrap_or_default().join(".meme-watcher");
                meme_node::import_file::locate(&[home])
            });
            let Some(file) = file else {
                eprintln!("no identity import file: give --file, set MEME_IDENTITIES_FILE or put it at ~/.meme-watcher/genesis/identities");
                return Ok(ExitCode::from(2));
            };
            match meme_node::import_file::identities_check(&file, snapshot.as_deref()) {
                Ok(r) => {
                    println!("file keccak256 equals the schedule's importFileHash {}", hex::encode(meme_node::predict_import::FILE_HASH));
                    print!("{r}");
                    println!("units equal the chain's count: {}", r.units == meme_node::predict_import::COUNT);
                    Ok(ExitCode::SUCCESS)
                }
                Err(e) => {
                    eprintln!("identities-check: {e:#}");
                    Ok(ExitCode::from(1))
                }
            }
        }
        Mode::HandleFixesCheck { file, extract_from, out } => Ok(ExitCode::from(meme_node::handle_fix_import::run_check(file, extract_from, out) as u8)),
        Mode::WavesCheck { file, snapshot, extract_from, out } => {
            let mut file = file;
            if let (Some(bin), Some(out)) = (extract_from, out) {
                match meme_node::waves_file::extract(&bin, &out, &meme_node::waves_file::FILE_HASH) {
                    Ok((at, n, copies)) => println!("extracted {n} bytes from offset {at} of the binary ({copies} copy/copies with the schedule's hash); written to {} (mode 600)", out.display()),
                    Err(e) => {
                        eprintln!("waves-check: {e:#}");
                        return Ok(ExitCode::from(1));
                    }
                }
                file = Some(out);
            }
            let home = std::env::var_os("HOME").map(PathBuf::from).unwrap_or_default().join(".meme-watcher");
            let file = file.or_else(|| meme_node::waves_file::locate(&[home.clone()]));
            let Some(file) = file else {
                eprintln!("no waves import file: give --file, set MEME_WAVES_FILE or put it at ~/.meme-watcher/genesis/waves (waves import file not available)");
                return Ok(ExitCode::from(2));
            };
            let ids = match meme_node::waves_file::identities_of(&[home]) {
                Ok(x) => x,
                Err(e) => {
                    eprintln!("waves-check: the identities file does not check out: {e:#}");
                    return Ok(ExitCode::from(1));
                }
            };
            if ids.is_none() {
                println!("note: no Identities v1 file found (MEME_IDENTITIES_FILE or ~/.meme-watcher/genesis/identities): rules 2 and 3 (the file's profiles are the identities') are not checked");
            }
            let plan = match meme_node::waves_file::plan_from_path(&file, ids.as_ref()) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("waves-check: {e:#}");
                    return Ok(ExitCode::from(1));
                }
            };
            println!("file keccak256 equals the schedule's wavesImportFileHash {}", hex::encode(meme_node::waves_file::FILE_HASH));
            println!("rows by list: {}", meme_node::waves_file::counts(plan.file()).iter().map(|(k, n)| format!("{k}:{n}")).collect::<Vec<_>>().join(" "));
            match meme_node::predict_waves::waves_check(&plan, snapshot.as_deref()) {
                Ok(r) => {
                    print!("{r}");
                    Ok(ExitCode::SUCCESS)
                }
                Err(e) => {
                    eprintln!("waves-check: {e:#}");
                    Ok(ExitCode::from(1))
                }
            }
        }
        Mode::OpsVsSnapshot { ops, snapshot } => {
            let b = std::fs::read(&snapshot)?;
            let raw = if b.starts_with(&[0x1f, 0x8b]) { meme_node::diskstate::read_gz(&snapshot)? } else { b };
            let (_, it) = meme_node::diskstate::snapshot_records(&raw)?;
            let mut rows: std::collections::BTreeMap<Vec<u8>, Vec<u8>> = std::collections::BTreeMap::new();
            let want: Vec<(Vec<u8>, Option<Vec<u8>>)> = std::fs::read_to_string(&ops)?.lines().filter(|l| !l.trim().is_empty()).map(|l| { let v: serde_json::Value = serde_json::from_str(l).unwrap(); (hex::decode(v[0].as_str().unwrap()).unwrap(), v[1].as_str().map(|x| hex::decode(x).unwrap())) }).collect();
            let keys: std::collections::BTreeSet<&Vec<u8>> = want.iter().map(|w| &w.0).collect();
            for (k, v) in it {
                if keys.contains(&k) {
                    rows.insert(k, v);
                }
            }
            let (mut same, mut diff, mut absent) = (0, 0, 0);
            for (k, v) in &want {
                let tag = hex::encode(&k[..k.len().min(2)]);
                let line = match (v, rows.get(k)) {
                    (Some(w), Some(r)) if w == r => { same += 1; "same".to_string() }
                    (Some(w), Some(r)) => { diff += 1; let at = w.iter().zip(r.iter()).position(|(a, b)| a != b).map(|i| i.to_string()).unwrap_or_else(|| "length".into()); 
                        // a 0901 balance row is a 4-byte tag and a big-endian u128: show both balances and the difference (a later block moves it too, [INF] unless nothing touched the account since)
                        let bal = if k.starts_with(&[0x09, 0x01]) && w.len() == 20 && r.len() == 20 { let (a, b) = (u128::from_be_bytes(w[4..20].try_into().unwrap()), u128::from_be_bytes(r[4..20].try_into().unwrap())); format!("; balance written {a}, snapshot {b}, snapshot - written = {}", b as i128 - a as i128) } else { String::new() };
                        format!("DIFFERENT (written {} bytes, snapshot {} bytes, first differing byte {at}{bal}{})", w.len(), r.len(), word_diff(w, r)) }
                    (Some(w), None) => { absent += 1; format!("absent in the snapshot (written {} bytes)", w.len()) }
                    (None, None) => { same += 1; "deleted-ok".to_string() }
                    (None, Some(r)) => { diff += 1; format!("DELETED by the block but the snapshot has a row of {} bytes", r.len()) }
                };
                println!("{tag} key {} bytes: {line}", k.len());
            }
            println!("{} ops: {same} same, {diff} different, {absent} absent", want.len());
            Ok(ExitCode::SUCCESS)
        }
        Mode::LightRing { data, light, to } => {
            let n = meme_node::light::node::rebuild_ring_checkpoint(&data, &light, to)?;
            println!("verified {n} blocks from genesis; wrote {}/ring/{to}.json. Restart the watcher.", light.display());
            Ok(ExitCode::SUCCESS)
        }
        Mode::SeedKept { data, snapshot, kept, rosters_from, rosters_from_chain } => {
            let r = meme_node::execute::seed_kept_with(&data, &snapshot, &kept, &rosters_from, rosters_from_chain.as_deref())?;
            for n in &r.roster_notes {
                println!("{n}");
            }
            println!("seedable snapshot at height {} ({} records), block root {}, written to {}", r.height, r.records, hex::encode(r.block_root), r.dir.display());
            Ok(ExitCode::SUCCESS)
        }
        Mode::Execute { data, state_dir, sf, from, to, report, trace, verbose, no_borrowed, save_resume, snapshot, fee_cover, guess } => {
            let r = meme_node::execute::run(&meme_node::execute::Opts { data, sf, state_dir, from, to, report, trace, verbose, no_borrowed, save_resume, snapshot, fee_cover, guess })?;
            println!("snapshot {} ({} records); blocks {}..={}: executed {}, state_root matched {}/{}; write sets equal to the real commit {}/{}", r.snapshot_height, r.snapshot_records, r.first, r.last_requested, r.executed, r.matched, r.last_requested + 1 - r.first, r.writes_equal, r.executed);
            println!("no input read from a commit; {} writes applied; final tries {} + {} leaves", r.ops_applied, r.final_app_leaves, r.final_reg_leaves);
            println!("peak RSS {} kB, disk {} bytes, {:.1} s", r.peak_rss_kb, r.disk_bytes, r.seconds);
            for c in &r.derived_item_checks {
                println!("derived TDH item of day {} vs the item of block {}: {}", c.day, c.height, if c.equal { "equal" } else { "DIFFERENT" });
            }
            if let Some(d) = &r.first_divergence {
                println!("FIRST DIVERGENCE at block {}: {} family {} key {} predicted {:?} real {:?} ({})", d.height, d.kind, d.family, d.key, d.predicted, d.real, d.detail);
            }
            Ok(if r.first_divergence.is_none() && r.matched == r.last_requested + 1 - r.first { ExitCode::SUCCESS } else { ExitCode::FAILURE })
        }
        Mode::ForkSchedule { file, epoch, slot, day, seal } => {
            use meme_node::fork_schedule::ForkSchedule;
            if let Some(p) = seal {
                let sealed = ForkSchedule::seal(&std::fs::read_to_string(&p)?)?;
                std::fs::write(&p, sealed)?;
                println!("sealed {}", p.display());
                return Ok(ExitCode::SUCCESS);
            }
            let s = ForkSchedule::load(file.as_deref())?;
            let (e, r) = (&s.body.ethereum, &s.body.rules);
            println!("fork schedule version {} ({} beacon forks, {} rule entries)", s.schedule_version, e.beacon_forks.len(), r.entries.len());
            println!("ethereum: schedule ends at epoch {} (scan horizon {} unix), weak subjectivity {} epochs", e.schedule_ends_at_epoch, e.scan_horizon_unix, e.weak_subjectivity_epochs);
            match r.schedule_ends_at_slot {
                Some(n) => println!("rules: last rule {}, schedule ends at slot {n}", r.entries.last().map_or(0, |x| x.version)),
                None => println!("rules: last rule {}, open-ended", r.entries.last().map_or(0, |x| x.version)),
            }
            let mut ok = true;
            let mut show = |what: &str, v: Result<String, meme_node::fork_schedule::ScheduleError>| match v {
                Ok(t) => println!("{what}: {t}"),
                Err(e) => {
                    ok = false;
                    println!("{what}: ERROR {e}");
                }
            };
            if let Some(n) = epoch {
                show(&format!("beacon epoch {n}"), s.beacon_fork_at_epoch(n).map(|f| f.name.clone()));
            }
            if let Some(n) = slot {
                show(&format!("rule at slot {n}"), s.rule_at_slot(n).map(|x| format!("rule {}", x.version)));
            }
            if let Some(d) = day {
                show(&format!("day {d} beacon"), s.beacon_fork_at_day(d).map(|f| f.name.clone()));
                show(&format!("day {d} rule"), s.rule_at_day(d).map(|x| format!("rule {}", x.version)));
            }
            Ok(if ok { ExitCode::SUCCESS } else { ExitCode::FAILURE })
        }
        Mode::Full => {
            eprintln!("this mode is not implemented yet; see README roadmap");
            Ok(ExitCode::from(2))
        }
    }
}

fn parse_guess(s: &str) -> Result<meme_node::tx_exec::Guess, String> {
    meme_node::tx_exec::Guess::parse(s).ok_or_else(|| format!("unknown guess {s:?} (lanes-used, spend-grant, roll-no-jobs, roll-apply-slips, all, none)"))
}
fn parse_fee_cover(s: &str) -> Result<meme_node::tx_exec::FeeCover, String> {
    meme_node::tx_exec::FeeCover::parse(s).ok_or_else(|| format!("unknown fee cover {s:?} (signer, anchor, waves, by-rule)"))
}

#[cfg(test)]
mod word_diff_tests {
    #[test]
    fn a_differing_balance_prints_words_and_decimals() {
        let (mut a, mut b) = (vec![9u8, 1, 0, 1], vec![9u8, 1, 0, 1]);
        a.extend(1_000u128.to_be_bytes());
        b.extend(1_250u128.to_be_bytes());
        let s = super::word_diff(&a, &b);
        assert!(s.contains("u128@4:1000/1250") && s.contains("differing words"), "{s}");
    }
}
