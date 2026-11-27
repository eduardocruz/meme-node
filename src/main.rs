use anyhow::Result;
use clap::{Parser, Subcommand};
use meme_node::{data, verify};
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Parser)]
#[command(name = "meme-node", about = "Independent 6529 validator (staged: verify -> consensus -> full)")]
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
        /// Local-API JSON lines {route, body} for cross-checks (optional).
        #[arg(long, default_value = "testdata/node-json.txt")]
        api: PathBuf,
        /// Validator public keys, `key_id pubkey48` per line.
        #[arg(long, default_value = "testdata/validator-pubkeys.txt")]
        pubkeys: PathBuf,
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
    /// Consensus scaffold: try hypotheses for the unknown proposer/RANDAO inputs against real headers.
    Consensus {
        /// Local-API JSON lines containing `/api/v1/chain/roster` (used when --roster is not given).
        #[arg(long, default_value = "testdata/node-json.txt")]
        api: PathBuf,
        /// Roster JSON file (`/chain/roster` body), e.g. spec/data/roster-current-20784.json.
        #[arg(long)]
        roster: Option<PathBuf>,
        /// Header scan (`headers-all.txt`). Without it, the 26 sample blocks are used.
        #[arg(long)]
        scan: Option<PathBuf>,
        /// Sample blocks, used when --scan is absent.
        #[arg(long, default_value = "testdata/blocks-dump.txt")]
        blocks: PathBuf,
        /// anchor.hex from the spec repo (its 32-byte words become anchor candidates).
        #[arg(long)]
        anchor: Option<PathBuf>,
        /// canonical-forks.txt (fork resolution); overrides --fork at the heights it lists.
        #[arg(long)]
        canonical: Option<PathBuf>,
        /// Which row to keep when several headers share a height: first or last.
        #[arg(long, default_value = "first")]
        fork: String,
        /// Cycle day whose roster is given (only slots from that day are scored).
        #[arg(long, default_value_t = 20784)]
        day: u64,
    },
    /// Local dashboard (read-only web page on 127.0.0.1): per-block results, spec coverage, consensus progress.
    Dashboard {
        #[arg(long, default_value = "testdata/blocks-dump.txt")]
        blocks: PathBuf,
        #[arg(long, default_value = "testdata/node-json.txt")]
        api: PathBuf,
        #[arg(long, default_value = "testdata/validator-pubkeys.txt")]
        pubkeys: PathBuf,
        /// Header scan, roster, anchor and canonical-forks files (optional, see `consensus`).
        #[arg(long)]
        scan: Option<PathBuf>,
        #[arg(long)]
        roster: Option<PathBuf>,
        #[arg(long)]
        anchor: Option<PathBuf>,
        #[arg(long)]
        canonical: Option<PathBuf>,
        #[arg(long, default_value_t = 20784)]
        day: u64,
        #[arg(long, default_value_t = 6529)]
        port: u16,
    },
    /// State execution, sync, networking, proposing and voting. Not implemented yet.
    Full,
}

fn main() -> Result<ExitCode> {
    match Cli::parse().mode {
        Mode::Verify { blocks, api, pubkeys, bls, verbose, json } => {
            let api = if api.exists() { Some(data::Api::load(&api)?) } else { None };
            let pk = data::load_pubkeys(&pubkeys)?;
            let report = verify::verify(&data::DumpFile(blocks), api.as_ref(), &pk, &verify::Options { bls })?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                report.print(verbose);
            }
            Ok(if report.failed() == 0 { ExitCode::SUCCESS } else { ExitCode::FAILURE })
        }
        Mode::Consensus { api, roster, scan, blocks, anchor, canonical, fork, day } => {
            use meme_node::consensus::{probe, scan as sc};
            let roster_json: serde_json::Value = match roster {
                Some(p) => serde_json::from_str(&std::fs::read_to_string(p)?)?,
                None => data::Api::load(&api)?.0.get("/api/v1/chain/roster").cloned().ok_or_else(|| anyhow::anyhow!("no roster in api data"))?,
            };
            let roster = probe::roster_from_api(&roster_json);
            let (chain, dups, from_slot) = match scan {
                Some(p) => {
                    let (c, d) = sc::load(&p, if fork == "last" { sc::Fork::Last } else { sc::Fork::First }, &match &canonical { Some(c) => sc::load_canonical(c)?, None => Default::default() })?;
                    (c, d, sc::day_first_slot(day))
                }
                None => {
                    use data::BlockSource;
                    let mut hs = Vec::new();
                    let mut prev: Option<u64> = None;
                    for b in data::DumpFile(blocks).blocks()? {
                        if prev.is_some_and(|p| b.height != p + 1) {
                            hs.clear(); // keep the longest contiguous run ending at the last block
                        }
                        prev = Some(b.height);
                        hs.push(probe::light_of(&meme_node::header::parse_header(&b.header)?));
                    }
                    (hs, 0, 0)
                }
            };
            let words: Vec<(String, meme_node::hash::B32)> = match anchor {
                Some(p) => {
                    let b = meme_node::hash::unhex(std::fs::read_to_string(p)?.trim())?;
                    b.get(18..).unwrap_or(&[]).chunks_exact(32).enumerate().map(|(i, c)| (format!("w{i}"), c.try_into().unwrap())).collect()
                }
                None => vec![],
            };
            println!("{} headers ({} extra rows at forked heights, fork={fork}), roster of {} seats, scoring slots >= {from_slot}", chain.len(), dups, roster.len());
            let mut res = probe::probe(&chain, &roster, from_slot, &probe::anchor_candidates(&words));
            res.sort_by_key(|h| std::cmp::Reverse(h.matches));
            for h in res.iter().take(12) {
                println!("{:>5}/{:<5} {}", h.matches, h.total, h.name);
            }
            println!("(credible only if it matches every scored block; chance level is a few percent)");
            Ok(ExitCode::SUCCESS)
        }
        Mode::Dashboard { blocks, api, pubkeys, scan, roster, anchor, canonical, day, port } => {
            meme_node::dashboard::serve(meme_node::dashboard::Config { blocks, api, pubkeys, scan, roster, anchor, canonical, day, port })?;
            Ok(ExitCode::SUCCESS)
        }
        Mode::Full => {
            eprintln!("this mode is not implemented yet; see README roadmap");
            Ok(ExitCode::from(2))
        }
    }
}
