//! Meme Watcher: the read-only product (passive follower + verifier + dashboard), with versioning and signed self-update.
//! `meme-node` stays reserved for the full validator; the development binary `meme-node` keeps all research modes.
//! Rules: docs/FOLLOWER.md section 2 apply to `follow`; `update` and `rollback` only ever touch this executable and
//! `~/.meme-watcher`, and talk to GitHub only (docs/WATCHER-RELEASES.md).
use anyhow::{bail, Result};
use clap::{Parser, Subcommand};
use meme_node::update::{self, sign, Check};
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Parser)]
#[command(name = "meme-watcher", version = meme_node::version::CLAP_VERSION, about = "Meme Watcher: read-only, non-voting 6529 chain watcher")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(clap::Args)]
struct UpdateNet {
    /// Route update traffic through this loopback proxy (for example `socks5h://127.0.0.1:9050`). GitHub is the only destination either way.
    #[arg(long)]
    proxy: Option<String>,
    /// The watcher's home (default ~/.meme-watcher): update status and state live in <home>/update.
    #[arg(long)]
    data_dir: Option<PathBuf>,
    /// Test hook: release API base. Only https://api.github.com or a loopback http URL is accepted.
    #[arg(long, hide = true)]
    api_base: Option<String>,
}

#[derive(Subcommand)]
enum Cmd {
    /// Check for a newer signed release and install it (verify first, then atomic swap; the old binary is kept for `rollback`).
    Update {
        /// Only check and report; change nothing.
        #[arg(long)]
        check: bool,
        /// Allow a downgrade or reinstall (never bypasses the signature or min_version).
        #[arg(long)]
        force: bool,
        /// Install exactly this version.
        #[arg(long)]
        to: Option<String>,
        /// Consider pre-releases.
        #[arg(long)]
        prerelease: bool,
        #[command(flatten)]
        net: UpdateNet,
    },
    /// Put the previous binary (`meme-watcher.prev`) back. Running it again toggles back.
    Rollback {
        #[command(flatten)]
        net: UpdateNet,
    },
    /// Release tooling, for the person who cuts releases (the private key never leaves that machine).
    Release {
        #[command(subcommand)]
        what: Release,
    },
    /// Print the version and build identity as JSON.
    Status,
    /// Local dashboard (read-only web page on 127.0.0.1) with the version and update status in its header.
    Dashboard {
        #[arg(long, default_value = "testdata/blocks-dump.txt")]
        blocks: PathBuf,
        #[arg(long, default_value = "testdata/node-json.txt")]
        api: PathBuf,
        #[arg(long, default_value = "testdata/validator-pubkeys.txt")]
        pubkeys: PathBuf,
        #[arg(long, default_value_t = 6529)]
        port: u16,
        /// The watcher's home (default ~/.meme-watcher): the update status is read from <home>/update/status.json.
        #[arg(long)]
        data_dir: Option<PathBuf>,
    },
    /// Read-only, non-voting follower over Tor (docs/FOLLOWER.md). Needs a build with `--features live`.
    Follow {
        /// SOCKS5 address of the follower's OWN Tor (loopback, not 9050 or 9150).
        #[arg(long)]
        socks: std::net::SocketAddr,
        /// Local file with one `/onion3/<host>:6529` multiaddr per line. Keep it outside any git repository.
        #[arg(long)]
        peers: PathBuf,
        /// The follower's data directory (default ~/.meme-watcher/follower); never the validator folder.
        #[arg(long)]
        data_dir: Option<PathBuf>,
        #[arg(long)]
        pubkeys: Option<PathBuf>,
        /// identify | status | blocks | follow
        #[arg(long, default_value = "follow")]
        stage: String,
        #[arg(long)]
        gossip: bool,
        #[arg(long)]
        start_height: Option<u64>,
        #[arg(long, default_value_t = 16)]
        count: u16,
        #[arg(long, default_value_t = 30)]
        poll_secs: u64,
        #[arg(long)]
        max_polls: Option<u64>,
        #[arg(long)]
        keep_identity: bool,
        /// Opt in: check for a newer signed release every N hours (0 = off). Only checks and logs unless --auto-update.
        #[arg(long, default_value_t = 0)]
        auto_check_hours: u64,
        /// With --auto-check-hours: also install a newer verified release (the running process is never restarted).
        #[arg(long)]
        auto_update: bool,
        /// Loopback proxy for the update checks (never used for the 6529 traffic, which has its own Tor).
        #[arg(long)]
        update_proxy: Option<String>,
        /// The watcher's home for update status (default ~/.meme-watcher).
        #[arg(long)]
        home: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum Release {
    /// Generate an Ed25519 signing key: writes the private seed to --out (mode 0600, must not exist, never inside a git repository) and prints the public key.
    Keygen {
        #[arg(long)]
        out: PathBuf,
    },
    /// Hash an artifact and write its manifest and signature next to it.
    Sign {
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        artifact: PathBuf,
        #[arg(long)]
        version: String,
        #[arg(long)]
        target: String,
        /// Oldest installed version allowed to update straight to this release.
        #[arg(long, default_value = "0.1.0")]
        min_version: String,
        #[arg(long)]
        out_dir: Option<PathBuf>,
    },
}

fn opts(net: UpdateNet) -> Result<update::Options> {
    update::Options::for_current(net.data_dir, net.proxy, net.api_base)
}

fn main() -> Result<ExitCode> {
    match Cli::parse().cmd {
        Cmd::Update { check, force, to, prerelease, net } => {
            let mut o = opts(net)?;
            o.force = force;
            o.to = to;
            o.prerelease = prerelease;
            println!("{} on {}", meme_node::version::long(), o.target);
            if check {
                match update::check_and_record(&o)? {
                    Check::UpToDate { latest } => println!("up to date{}", latest.map(|l| format!(" (latest release {l})")).unwrap_or_default()),
                    Check::Available(c) => println!("update available: {} (signature verified, key list embedded in this binary). Run `meme-watcher update` to install it.", c.version),
                }
            } else {
                match update::apply(&o)? {
                    None => println!("already up to date, nothing changed"),
                    Some(a) => println!("updated {} -> {}. Previous binary kept at {} (`meme-watcher rollback` restores it). Restart the watcher to run the new version.", a.from, a.to, a.prev.display()),
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Rollback { net } => {
            let o = opts(net)?;
            let (from, to) = update::rollback(&o)?;
            println!("rolled back {from} -> {to}. Restart the watcher to run it. (Running `rollback` again toggles back.)");
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Release { what } => match what {
            Release::Keygen { out } => {
                let vk = sign::keygen(&out)?;
                println!("private seed written to {} (mode 0600). Keep it on this machine only; never commit it.", out.display());
                println!("public key (add this entry to data/release-keys.json and commit that, nothing else):");
                println!("{}", serde_json::to_string_pretty(&sign::key_entry_json(&vk))?);
                Ok(ExitCode::SUCCESS)
            }
            Release::Sign { key, artifact, version, target, min_version, out_dir } => {
                let sk = sign::read_seed(&key)?;
                let created = meme_node::civil::ymd(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_secs());
                let s = sign::sign_artifact(&sk, &artifact, &version, &target, &min_version, &created, out_dir.as_deref())?;
                println!("manifest {}\nsignature {}\nsha256 {}\nkey_id {}", s.manifest_path.display(), s.sig_path.display(), s.manifest.sha256, sign::key_id(&sk.verifying_key().to_bytes()));
                Ok(ExitCode::SUCCESS)
            }
        },
        Cmd::Status => {
            println!("{}", meme_node::version::info_json());
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Dashboard { blocks, api, pubkeys, port, data_dir } => {
            let home = match data_dir {
                Some(d) => d,
                None => update::default_home()?,
            };
            let consensus = meme_node::consensus::report::Inputs { blocks: blocks.clone(), api: api.clone(), scan: None, canonical: None, oracle: None, anchor: None, rosters: None, roster: None, day: 0 }.with_fixture_defaults();
            meme_node::dashboard::serve(meme_node::dashboard::Config { blocks, api, pubkeys, consensus, port, product: "meme-watcher", home: Some(home) })?;
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Follow { socks, peers, data_dir, pubkeys, stage, gossip, start_height, count, poll_secs, max_polls, keep_identity, auto_check_hours, auto_update, update_proxy, home } => {
            if auto_update && auto_check_hours == 0 {
                bail!("--auto-update needs --auto-check-hours N");
            }
            #[cfg(not(feature = "live"))]
            {
                let _ = (socks, peers, data_dir, pubkeys, stage, gossip, start_height, count, poll_secs, max_polls, keep_identity, update_proxy, home);
                bail!("`follow` is not compiled in: rebuild with `cargo build --release --features live` (docs/FOLLOWER.md)");
            }
            #[cfg(feature = "live")]
            {
                use meme_node::follower::live::run::{run, Config, Stage};
                let home = match home {
                    Some(h) => h,
                    None => update::default_home()?,
                };
                if auto_check_hours > 0 {
                    // Separate from the 6529 traffic: plain HTTPS to GitHub (optionally through a loopback proxy), own thread.
                    let o = update::Options::for_current(Some(home.clone()), update_proxy, None)?;
                    eprintln!("[update] auto-check every {auto_check_hours}h ({})", if auto_update { "will install verified releases; never restarts" } else { "check and log only" });
                    update::spawn_auto(o, auto_check_hours, auto_update);
                }
                let data_dir = data_dir.unwrap_or_else(|| home.join("follower"));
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
    }
}
