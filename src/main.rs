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
    /// Committees, proposer selection, finality. Not implemented yet (blocked on spec: MISSING 4.1-4.3).
    Consensus,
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
        Mode::Consensus | Mode::Full => {
            eprintln!("this mode is not implemented yet; see README roadmap");
            Ok(ExitCode::from(2))
        }
    }
}
