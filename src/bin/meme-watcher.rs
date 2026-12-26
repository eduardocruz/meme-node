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
    /// Release source as owner/name (default: compiled-in, or $MEME_WATCHER_RELEASE_REPO). Releases must still be signed by the embedded release keys.
    #[arg(long, value_name = "OWNER/NAME")]
    repo: Option<String>,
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
    /// Headless core (what the menu-bar app and the systemd units start): the loopback status endpoint
    /// `http://127.0.0.1:6540/api/status` and dashboard, the follower when configured, and opt-in update checks.
    Run {
        /// Loopback port for the status endpoint and dashboard (default: $MEME_WATCHER_PORT or 6540).
        #[arg(long)]
        port: Option<u16>,
        /// The watcher's home (default $MEME_WATCHER_HOME, else systemd's $STATE_DIRECTORY, else ~/.meme-watcher).
        #[arg(long)]
        home: Option<PathBuf>,
        /// SOCKS5 address of the follower's OWN Tor (default $MEME_WATCHER_SOCKS). Without it no follower is started.
        #[arg(long)]
        socks: Option<std::net::SocketAddr>,
        /// Dial list (default $MEME_WATCHER_PEERS, else <home>/peers.txt).
        #[arg(long)]
        peers: Option<PathBuf>,
        #[arg(long)]
        pubkeys: Option<PathBuf>,
        #[arg(long, default_value_t = 30)]
        poll_secs: u64,
        /// Opt in: check for a newer signed release every N hours (0 = off). Checks and logs only unless --auto-update.
        #[arg(long)]
        auto_check_hours: Option<u64>,
        /// With --auto-check-hours: install a newer verified release. The running process keeps the old version until restarted.
        #[arg(long)]
        auto_update: bool,
        /// With --auto-update: exit (code 0) after installing, so a supervisor (systemd Restart=always) starts the new version.
        #[arg(long)]
        exit_after_update: bool,
        /// Loopback proxy for the update checks.
        #[arg(long)]
        update_proxy: Option<String>,
    },
    /// Rule 13's handle corrections file (private, 52 bytes): check it, or with --extract-from cut it out of the installed official 6529 Validator app's binary (read only, the binary is never run)
    /// into ~/.meme-watcher/genesis/handleFixes-<hash> (mode 600). Prints the hash and the entry count only.
    HandleFixesCheck {
        /// The file to check (default: $MEME_HANDLE_FIXES_FILE, then ~/.meme-watcher/genesis/handleFixes-<hash>).
        #[arg(long)]
        file: Option<PathBuf>,
        /// The official release binary to cut it from (the app's `validator` file inside the .app; 0.31.6 or later).
        #[arg(long)]
        extract_from: Option<PathBuf>,
        /// Where --extract-from writes it (default ~/.meme-watcher/genesis/handleFixes-<hash>).
        #[arg(long, requires = "extract_from")]
        out: Option<PathBuf>,
    },
    /// Show the running watcher's status (asks http://127.0.0.1:6540/api/status); with none running, prints version and `offline`.
    Status {
        #[arg(long)]
        port: Option<u16>,
    },
    /// Advisory cross-check: compare the newest verified headers with gateway.6529.io (read only; the gateway is never a block source).
    /// Writes `<home>/gateway-check.json` and prints it. Exit code 1 when a root disagrees.
    GatewayCheck {
        /// The watcher's home (default ~/.meme-watcher).
        #[arg(long)]
        home: Option<PathBuf>,
        /// Verified-header log (default: <home>/light/headers.log, else <home>/chain/light/headers.log).
        #[arg(long)]
        headers_log: Option<PathBuf>,
        /// How many of the newest verified blocks to compare (default 20, at most 200).
        #[arg(long, default_value_t = 20)]
        limit: usize,
    },
    /// Local dashboard (read-only web page on 127.0.0.1) with the version and update status in its header.
    Dashboard {
        #[arg(long, default_value = "testdata/blocks-dump.txt")]
        blocks: PathBuf,
        #[arg(long, default_value = "testdata/node-json.txt")]
        api: PathBuf,
        #[arg(long, default_value = "testdata/validator-pubkeys.txt")]
        pubkeys: PathBuf,
        #[arg(long, default_value_t = 6540)]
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
    update::Options::for_current(net.data_dir, net.proxy, net.api_base, net.repo)
}

fn env_port() -> u16 {
    std::env::var("MEME_WATCHER_PORT").ok().and_then(|p| p.parse().ok()).unwrap_or(meme_node::watcher_status::DEFAULT_PORT)
}

/// GET /api/status on 127.0.0.1 (loopback only), 2 s timeouts. None when nothing answers.
fn fetch_status(port: u16) -> Option<String> {
    use std::io::{Read, Write};
    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    let mut s = std::net::TcpStream::connect_timeout(&addr, std::time::Duration::from_secs(2)).ok()?;
    s.set_read_timeout(Some(std::time::Duration::from_secs(2))).ok()?;
    write!(s, "GET /api/status HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n").ok()?;
    let mut t = String::new();
    s.read_to_string(&mut t).ok()?;
    t.split_once("\r\n\r\n").map(|(_, b)| b.trim().to_string())
}

/// Start the follower on its own thread and runtime when it is configured and compiled in; record its state for /api/status.
fn start_follower(home: &std::path::Path, socks: Option<std::net::SocketAddr>, peers: Option<PathBuf>, pubkeys: Option<PathBuf>, poll_secs: u64, clearnet: bool, keep_from: Option<u64>) {
    use meme_node::watcher_status::{set_follower, set_follower_dir, Follower};
    let dir = home.join("follower");
    let kept_dir = home.join("kept-snapshots");
    set_follower_dir(dir.clone());
    let (Some(socks), Some(peers)) = (socks, peers) else {
        set_follower(Follower::Off, Some("no follower configured: pass --socks and --peers (or MEME_WATCHER_SOCKS, MEME_WATCHER_PEERS or <home>/peers.txt; they are remembered in <home>/config.json once given)".into()));
        return;
    };
    #[cfg(not(feature = "live"))]
    {
        let _ = (socks, peers, pubkeys, poll_secs, dir, kept_dir, clearnet, keep_from);
        set_follower(Follower::Off, Some("this build has no live follower (build with --features live)".into()));
    }
    #[cfg(feature = "live")]
    {
        use meme_node::follower::live::run::{run, Config, Stage};
        set_follower(Follower::Starting, None);
        std::thread::spawn(move || {
            let res = (|| -> Result<()> {
                let mut cfg = Config::new(socks, peers, dir);
                cfg.pubkeys = pubkeys;
                cfg.stage = Stage::Follow;
                cfg.poll_secs = poll_secs;
                // Direct-internet fallback after a whole round of onion dials failed (docs/FOLLOWER.md section 7): MEME_WATCHER_CLEARNET=0 or `"clearnet": false` in config.json turns it off.
                cfg.clearnet = clearnet;
                // Light mode (docs/LIGHT-MODE.md): every block is verified as it arrives, state on disk, checkpoint and resume.
                // Opt-in executor level (docs/LIGHT-MODE.md): MEME_WATCHER_EXEC_DIR = a directory written by `meme-node execute --save-resume`. Off when unset.
                let exec_dir = std::env::var("MEME_WATCHER_EXEC_DIR").ok().filter(|d| !d.is_empty()).map(PathBuf::from);
                cfg.light = Some(meme_node::light::NodeCfg { exec_dir, kept_dir: Some(kept_dir), keep_bodies_from: keep_from, validator_chain: std::env::var("MEME_WATCHER_VALIDATOR_CHAIN").ok().filter(|d| !d.is_empty()).map(PathBuf::from), eth_derive: true, ..Default::default() });
                let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
                set_follower(Follower::Running, None);
                rt.block_on(run(cfg))?;
                Ok(())
            })();
            match res {
                Ok(()) => set_follower(Follower::Failed, Some("follower stopped".into())),
                Err(e) => set_follower(Follower::Failed, Some(meme_node::follower::policy::redact(&format!("{e:#}")))),
            }
        });
    }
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
        Cmd::HandleFixesCheck { file, extract_from, out } => Ok(ExitCode::from(meme_node::handle_fix_import::run_check(file, extract_from, out) as u8)),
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
        Cmd::GatewayCheck { home, headers_log, limit } => {
            let home = match home {
                Some(h) => h,
                None => update::default_home()?,
            };
            let log = headers_log.unwrap_or_else(|| {
                let a = home.join("light").join("headers.log");
                if a.is_file() { a } else { home.join("chain").join("light").join("headers.log") }
            });
            let limit = limit.clamp(1, 200);
            let local = meme_node::gateway::read_headers(&log, limit)?;
            let rep = meme_node::gateway::check(&meme_node::gateway::Http::new(meme_node::gateway::GATEWAY)?, &local, limit)?;
            let text = serde_json::to_string_pretty(&rep)?;
            std::fs::write(home.join("gateway-check.json"), &text)?;
            println!("{text}");
            Ok(if rep["mismatches"].as_array().is_some_and(|m| !m.is_empty()) { ExitCode::from(1) } else { ExitCode::SUCCESS })
        }
        Cmd::Status { port } => {
            let port = port.unwrap_or_else(env_port);
            match fetch_status(port) {
                Some(body) => println!("{body}"),
                None => {
                    let mut v = meme_node::version::info_json();
                    v["state"] = "offline".into();
                    println!("{v}");
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Run { port, home, socks, peers, pubkeys, poll_secs, auto_check_hours, auto_update, exit_after_update, update_proxy } => {
            let port = port.unwrap_or_else(env_port);
            let home = match home {
                Some(h) => h,
                None => update::default_home()?,
            };
            meme_node::follower::store::guard_path(&home)?;
            std::fs::create_dir_all(&home)?;
            // follower settings: flags win and are remembered in <home>/config.json; without them the stored values are used (docs/WATCHER-MAC.md)
            let mut cfg = meme_node::watcher_config::WatcherConfig::load(&home);
            if cfg.remember(socks.map(|s| s.to_string()), peers.as_ref().map(|p| p.display().to_string()), auto_check_hours) {
                if let Err(e) = cfg.save(&home) {
                    eprintln!("[config] could not save {}: {e:#}", meme_node::watcher_config::WatcherConfig::path(&home).display());
                }
            }
            let (socks, peers) = (socks.or_else(|| std::env::var("MEME_WATCHER_SOCKS").ok().and_then(|s| s.parse().ok())).or_else(|| cfg.socks.as_deref().and_then(|s| s.parse().ok())), peers.or_else(|| std::env::var("MEME_WATCHER_PEERS").ok().map(PathBuf::from)).or_else(|| cfg.peers.as_deref().map(PathBuf::from)));
            let auto_check_hours = auto_check_hours.or(cfg.auto_check_hours).unwrap_or(0);
            if auto_update && auto_check_hours == 0 {
                bail!("--auto-update needs --auto-check-hours N");
            }
            eprintln!("{} (core) home {}", meme_node::version::long(), home.display());
            if auto_check_hours > 0 {
                let o = update::Options::for_current(Some(home.clone()), update_proxy, None, None)?;
                eprintln!("[update] auto-check every {auto_check_hours}h ({})", if auto_update { "will install verified releases" } else { "check and log only" });
                update::spawn_auto(o, auto_check_hours, auto_update, exit_after_update);
            }
            let peers = peers.or_else(|| Some(home.join("peers.txt")).filter(|p| p.is_file()));
            let clearnet = meme_node::watcher_config::clearnet_enabled(std::env::var("MEME_WATCHER_CLEARNET").ok().as_deref(), &cfg);
            eprintln!("[follower] direct-internet fallback {} (MEME_WATCHER_CLEARNET=0 turns it off)", if clearnet { "on" } else { "off" });
            let keep_from = meme_node::light::bodies::keep_from_height(std::env::var("MEME_WATCHER_KEEP_FROM").ok().as_deref(), cfg.keep_bodies_from_height);
            eprintln!("[follower] keeping the contents of blocks {} (MEME_WATCHER_KEEP_FROM or keep_bodies_from_height in config.json; 0 = only the newest 64)", keep_from.map(|h| format!("from height {h}")).unwrap_or_else(|| "off".into()));
            start_follower(&home, socks, peers, pubkeys, poll_secs, clearnet, keep_from);
            // plain-language live status for the pages: <home>/live-status.json every 15 s and on each new block
            meme_node::live_status::spawn_writer(home.clone());
            let consensus = meme_node::consensus::report::Inputs { blocks: "testdata/blocks-dump.txt".into(), api: "testdata/node-json.txt".into(), scan: None, canonical: None, oracle: None, anchor: None, rosters: None, roster: None, day: 0 }.with_fixture_defaults();
            meme_node::dashboard::serve(meme_node::dashboard::Config { blocks: "testdata/blocks-dump.txt".into(), api: "testdata/node-json.txt".into(), pubkeys: "testdata/validator-pubkeys.txt".into(), consensus, port, product: "meme-watcher", home: Some(home) })?;
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Dashboard { blocks, api, pubkeys, port, data_dir } => {
            let home = match data_dir {
                Some(d) => d,
                None => update::default_home()?,
            };
            let consensus = meme_node::consensus::report::Inputs { blocks: blocks.clone(), api: api.clone(), scan: None, canonical: None, oracle: None, anchor: None, rosters: None, roster: None, day: 0 }.with_fixture_defaults();
            meme_node::watcher_status::set_follower(meme_node::watcher_status::Follower::Off, Some("dashboard only: no follower in this process".into()));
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
                    let o = update::Options::for_current(Some(home.clone()), update_proxy, None, None)?;
                    eprintln!("[update] auto-check every {auto_check_hours}h ({})", if auto_update { "will install verified releases; never restarts" } else { "check and log only" });
                    update::spawn_auto(o, auto_check_hours, auto_update, false);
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
