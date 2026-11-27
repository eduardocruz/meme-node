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
        /// Consecutive blocks, same JSON-lines format as `verify --blocks` (body may be empty).
        #[arg(long, default_value = "testdata/blocks-dump.txt")]
        blocks: PathBuf,
        /// Local-API JSON lines containing `/api/v1/chain/roster`.
        #[arg(long, default_value = "testdata/node-json.txt")]
        api: PathBuf,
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
        Mode::Consensus { blocks, api } => {
            use data::BlockSource;
            let api = data::Api::load(&api)?;
            let roster = meme_node::consensus::probe::roster_from_api(api.0.get("/api/v1/chain/roster").ok_or_else(|| anyhow::anyhow!("no roster in api data"))?);
            let mut hs = Vec::new();
            let mut prev: Option<u64> = None;
            for b in data::DumpFile(blocks).blocks()? {
                // keep the longest contiguous run ending at the last block
                if prev.is_some_and(|p| b.height != p + 1) {
                    hs.clear();
                }
                prev = Some(b.height);
                hs.push(meme_node::header::parse_header(&b.header)?);
            }
            println!("{} contiguous headers, roster of {} seats", hs.len(), roster.len());
            let mut res = meme_node::consensus::probe::probe(&hs, &roster);
            res.sort_by_key(|h| std::cmp::Reverse(h.matches));
            for h in res {
                println!("{:>3}/{:<3} {}", h.matches, h.total, h.name);
            }
            println!("(a hypothesis is only credible if it matches every block; chance level is low single digits)");
            Ok(ExitCode::SUCCESS)
        }
        Mode::Full => {
            eprintln!("this mode is not implemented yet; see README roadmap");
            Ok(ExitCode::from(2))
        }
    }
}
