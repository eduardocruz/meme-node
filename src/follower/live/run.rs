//! The `meme-node follow` session: connect over Tor, identify, one Status poll, a BlocksRequest by range, then a
//! polling loop that pulls new blocks each slot. Every received block is verified (`check::check_block`: header,
//! body root, BLS proposal signature and RANDAO reveal) before it is stored. Nothing is ever sent except
//! `chain-status` and `chain-blocks` requests (and the libp2p identify/ping/gossipsub housekeeping).
use super::dialplan::{self, Attempt, Dialer, Outcome};
use super::net::{self, FollowBehaviourEvent, FollowSwarm};
use crate::follower::blocks::{BlockMessage, BlocksRequest, BlocksResponse};
use crate::follower::check::{check_block, sanitize_pubkeys, Pubkeys, Verdict};
use crate::follower::ids::{ChainTopic, NetworkTags};
use crate::follower::status::{self, Status};
use crate::follower::store::{guard_path, hex_short, outside_git, BlockStore, DataDir, Kind, SessionLog};
use anyhow::{anyhow, bail, ensure, Context, Result};
use libp2p::gossipsub::{self, MessageAcceptance};
use libp2p::request_response::{self, Message, OutboundRequestId};
use libp2p::swarm::SwarmEvent;
use libp2p::{identify, identity, Multiaddr, PeerId};
use futures::StreamExt;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use crate::light::{LightNode, NodeCfg};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::time::{timeout, Instant};

/// How far a run goes. Each stage includes the earlier ones (docs/FOLLOWER.md section 6 steps 2 to 7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Stage {
    /// Dial, identify, compare the protocol list, stop.
    Identify,
    /// Identify plus one `chain-status`.
    Status,
    /// Status plus one `chain-blocks` by-range request, stored and verified.
    Blocks,
    /// The polling loop.
    Follow,
}

impl std::str::FromStr for Stage {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        match s {
            "identify" => Ok(Self::Identify),
            "status" => Ok(Self::Status),
            "blocks" => Ok(Self::Blocks),
            "follow" => Ok(Self::Follow),
            x => Err(format!("unknown stage {x:?}, expected identify|status|blocks|follow")),
        }
    }
}

#[derive(Debug, Clone)]
pub struct Config {
    pub socks: SocketAddr,
    pub peers_file: PathBuf,
    pub data_dir: PathBuf,
    pub pubkeys: Option<PathBuf>,
    pub stage: Stage,
    pub gossip: bool,
    /// First height of the `blocks` stage and of an empty store (default: a window ending at the peer's head).
    pub start_height: Option<u64>,
    /// Blocks per request, 1..=64 (the doc's rate budget for the loop is 16).
    pub count: u16,
    /// Seconds between status polls in the follow loop, at least 30 (one mainnet slot).
    pub poll_secs: u64,
    /// Stop the follow loop after this many polls (default: until Ctrl-C).
    pub max_polls: Option<u64>,
    pub keep_identity: bool,
    /// Test hook only (not reachable from the CLI): the lowest allowed `poll_secs`. The rule is 30, one mainnet slot.
    #[doc(hidden)]
    pub poll_floor_secs: u64,
    /// Dial attempts over all peers before giving up.
    pub max_dials: u32,
    pub tags: NetworkTags,
    /// Meme Watcher (light mode): verify every block continuously and persist a checkpoint (docs/LIGHT-MODE.md).
    pub light: Option<NodeCfg>,
    /// Pause between catch-up requests (default 2 s). Below 1 s only against the loopback benchmark peer.
    pub catchup_pace: Duration,
    /// Loopback-only HTTP status endpoint (127.0.0.1:port), light mode.
    pub status_port: Option<u16>,
    /// Checkpoint and status line every this many seconds in the follow loop (light mode).
    pub status_every_secs: u64,
    /// Fallback to the direct internet (docs/FOLLOWER.md section 6b): as soon as a machine's onion dial failed, dial that machine's own
    /// `/ip4/<ip>/tcp/...` addresses. Off here (`meme-node follow` stays Tor only); `meme-watcher` turns it on unless `MEME_WATCHER_CLEARNET=0`.
    pub clearnet: bool,
}

/// The made-up onion host the loopback benchmark peer is dialed under. It is not a valid onion address, so a run with it
/// can never reach Tor; only a peers file made of it may use a catch-up pace below one second.
pub const BENCH_ONION: &str = "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx";

impl Config {
    pub fn new(socks: SocketAddr, peers_file: PathBuf, data_dir: PathBuf) -> Self {
        Self {
            socks,
            peers_file,
            data_dir,
            pubkeys: None,
            stage: Stage::Identify,
            gossip: false,
            start_height: None,
            count: 16,
            poll_secs: 30,
            max_polls: None,
            keep_identity: false,
            poll_floor_secs: 30,
            max_dials: 6,
            tags: NetworkTags::MAINNET,
            light: None,
            catchup_pace: CATCHUP_PACE,
            status_port: None,
            status_every_secs: 30,
            clearnet: false,
        }
    }
}

#[derive(Debug, Default, Clone)]
pub struct Summary {
    pub head: Option<u64>,
    pub verified: usize,
    pub unsigned: usize,
    pub rejected: usize,
    pub top: Option<u64>,
    pub polls: u64,
    pub gossip_msgs: usize,
}

/// Check the SOCKS address: loopback only, and not the default Tor ports (9050, 9150), which belong to other Tor clients.
pub fn check_socks(a: SocketAddr) -> Result<()> {
    ensure!(a.ip().is_loopback(), "--socks must be a loopback address");
    ensure!(!matches!(a.port(), 9050 | 9150), "--socks must not be a default Tor port (9050, 9150): start the follower's own Tor on another port");
    Ok(())
}

#[derive(Debug)]
enum Ev {
    Connected(PeerId),
    Closed(PeerId),
    DialFailed(String),
    Identified { peer: PeerId, agent: String, proto: String, protocols: Vec<String>, listen: Vec<Multiaddr> },
    Status { id: OutboundRequestId, resp: Result<Vec<u8>, String> },
    Blocks { id: OutboundRequestId, resp: Result<Vec<u8>, String> },
    TdhLists { id: OutboundRequestId, resp: Result<Vec<u8>, String> },
    Other,
}

struct Session {
    /// onion3 addresses a connected peer announced in its identify record (memory only, never written, at most `MAX_LEARNED`).
    learned: Vec<Multiaddr>,
    last_tip_probe: Option<std::time::Instant>,
    swarm: FollowSwarm,
    log: SessionLog,
    store: BlockStore,
    keys: Pubkeys,
    cfg: Config,
    sum: Summary,
    stop: bool,
    /// Seconds to add to the next backoff (the computer slept during the last dial).
    extra_backoff: u64,
    light: Option<LightNode>,
    /// The connected peer lists `chain-tdh-lists` in its identify protocols (the verified TDH day lists are fetched only then).
    peer_tdh_lists: bool,
    status_json: Arc<Mutex<String>>,
    last_status: std::time::Instant,
}

/// The peer's chain continues from a different block than our tip (see `ingest`): reported, never counted as a failure of the peer.
#[derive(Debug)]
pub struct ForkAtTip(pub String);
impl std::fmt::Display for ForkAtTip {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for ForkAtTip {}

const DIAL_WAIT: Duration = Duration::from_secs(150);
const IDENTIFY_WAIT: Duration = Duration::from_secs(70);
const REQUEST_WAIT: Duration = Duration::from_secs(75);
/// Per-peer limits of docs/FOLLOWER.md section 5 (rate budget for P1).
const MAX_CONSECUTIVE_FAILURES: u32 = 3;
const MAX_CATCHUP_REQUESTS: u32 = 64;
const CATCHUP_PACE: Duration = Duration::from_secs(2);
const GOSSIP_STORE_CAP: usize = 2000;
const MAX_LEARNED: usize = 32;

fn load_identity(d: &DataDir, keep: bool) -> Result<identity::Keypair> {
    if !keep {
        return Ok(identity::Keypair::generate_ed25519());
    }
    let p = d.p2p().join("identity.key");
    if p.exists() {
        return identity::Keypair::from_protobuf_encoding(&std::fs::read(&p)?).map_err(|e| anyhow!("identity.key: {e}"));
    }
    let k = identity::Keypair::generate_ed25519();
    std::fs::write(&p, k.to_protobuf_encoding().map_err(|e| anyhow!("{e}"))?)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(k)
}

pub async fn run(cfg: Config) -> Result<Summary> {
    ensure!((1..=64).contains(&cfg.count), "--count must be 1..=64");
    ensure!(cfg.poll_secs >= cfg.poll_floor_secs, "--poll-secs must be at least {} (one slot)", cfg.poll_floor_secs);
    check_socks(cfg.socks)?;
    for p in [&cfg.peers_file, &cfg.data_dir].into_iter().chain(cfg.pubkeys.as_ref()) {
        guard_path(p)?;
    }
    outside_git(&cfg.peers_file)?;
    let mut peers = dialplan::parse_machines(&std::fs::read_to_string(&cfg.peers_file).context("reading the peers file")?)?;
    ensure!(!dialplan::round_plan(&peers, &[], cfg.clearnet).is_empty(), "the peers file has no address this run may dial (onion addresses over Tor, or direct ones with the fallback on)");
    let dir = DataDir::open(&cfg.data_dir)?;
    let mut log = SessionLog::open(&dir, "follow")?;
    let keys = match &cfg.pubkeys {
        Some(p) => {
            let all = crate::data::load_pubkeys(p)?;
            let n = all.len();
            let ok = sanitize_pubkeys(all);
            log.line(&format!("pubkeys: {} usable of {n}", ok.len()));
            ok
        }
        None => {
            log.line("pubkeys: none given, blocks can only be stored as unsigned");
            Pubkeys::new()
        }
    };
    if cfg.catchup_pace < Duration::from_secs(1) {
        ensure!(peers.iter().all(|m| m.onion.as_ref().is_some_and(|a| a.to_string().contains(BENCH_ONION))), "--catchup-pace below one second is only allowed for the loopback benchmark peer");
    }
    let store = BlockStore::open(&dir)?;
    let status_json = Arc::new(Mutex::new(String::new()));
    let mut light = None;
    if let Some(nc) = &cfg.light {
        let mut n = LightNode::open(&dir.root, nc.clone())?;
        for l in n.drain_log() {
            log.line(&l);
        }
        if let Some(port) = cfg.status_port {
            let a = crate::light::status::serve(port, status_json.clone())?;
            log.line(&format!("light: status endpoint on 127.0.0.1:{} (loopback, read only)", a.port()));
        }
        light = Some(n);
    }
    log.line(&format!("store: {} verified, {} unsigned, top {:?}", store.count(Kind::Verified), store.count(Kind::Unsigned), store.top().map(|t| t.0)));
    let swarm = net::build_swarm(load_identity(&dir, cfg.keep_identity)?, cfg.socks, cfg.gossip, cfg.tags, cfg.clearnet)?;
    let mut s = Session { learned: Vec::new(), last_tip_probe: None, swarm, log, store, keys, cfg, sum: Summary::default(), stop: false, extra_backoff: 0, light, peer_tdh_lists: false, status_json, last_status: std::time::Instant::now() };
    s.light_flush(true);
    if s.cfg.gossip {
        for t in ChainTopic::ALL {
            net::subscribe(&mut s.swarm, &s.cfg.tags, t)?;
        }
        s.log.line("gossip: subscribed to the 3 chain topics, every message is reported Ignore");
    }
    s.log.line(&format!("stage {:?}, {} peers, socks on loopback, direct-internet fallback {}", s.cfg.stage, peers.len(), if s.cfg.clearnet { "on" } else { "off" }));

    if s.cfg.clearnet && !peers.iter().any(|m| !m.direct.is_empty()) {
        s.log.line("the peers file has onion addresses only, so the direct-internet fallback has nothing to dial: use the one-row-per-machine layout (docs/FOLLOWER.md section 6b)");
    }
    // The executor's catch-up from blocks already on disk needs no peer: run it now, before the first dial.
    s.pump_local_all().await;
    let mut failures = 0u32;
    let mut dialed = 0u32;
    let mut round = 0u32;
    // Light mode keeps dialing for as long as the process lives (a bad Tor connection or a sleeping computer must not end the follower and with it the
    // executor); other modes stop after `max_dials`.
    // One round = every onion address (the file's machines, then the learned ones), and only when all of those failed and the fallback is on, each machine's
    // direct addresses, tcp first (`dialplan`). The first session that connects ends the walk.
    loop {
        if s.stop {
            break;
        }
        // The dial list is re-read before every round, so a peers file updated while the follower runs (new onion addresses of
        // restarted validators) is used without a restart; a file that cannot be read or parsed keeps the last good list.
        if round > 0 {
            match std::fs::read_to_string(&s.cfg.peers_file).map_err(anyhow::Error::from).and_then(|t| dialplan::parse_machines(&t)) {
                Ok(p) => {
                    if p != peers {
                        s.log.line(&format!("peers file changed: now {} peers", p.len()));
                    }
                    peers = p;
                }
                Err(e) => s.log.line(&format!("peers file not re-read, keeping the last list: {e:#}")),
            }
        }
        round += 1;
        let plan = dialplan::round_plan(&peers, &s.learned, s.cfg.clearnet);
        let max = if s.light.is_some() { None } else { Some(s.cfg.max_dials) };
        match dialplan::drive(&mut s, &plan, &mut failures, &mut dialed, max).await {
            Outcome::AllFailed => {
                if plan.is_empty() {
                    s.sleep_pumping(Duration::from_secs(30)).await;
                }
            }
            Outcome::Done(_) | Outcome::Stopped | Outcome::Limit => break,
        }
    }
    s.sum.top = s.top().map(|t| t.0);
    s.light_flush(true);
    s.log.line(&format!("done: {:?}", s.sum));
    Ok(s.sum)
}

fn topic_suffix(t: &str) -> &str {
    t.rsplit('/').next().unwrap_or(t)
}

impl Dialer for Session {
    async fn dial(&mut self, n: u32, a: &Attempt) -> Result<()> {
        self.log.line(&format!("dial attempt {n} ({})", a.describe()));
        let (t0, w0) = (Instant::now(), std::time::SystemTime::now());
        let res = self.on_peer(a).await;
        // a sleeping computer: the monotonic clock stops or the wall clock jumps; Tor circuits need minutes to recover afterwards (only logged, Tor is not touched)
        let jump = std::time::SystemTime::now().duration_since(w0).unwrap_or_default().as_secs() as i64 - t0.elapsed().as_secs() as i64;
        if jump.abs() > 60 {
            self.log.line(&format!("the clock jumped about {jump} s during this attempt (the computer slept or woke): Tor circuits need a few minutes to work again; waiting a little longer before the next dial"));
            self.extra_backoff = 30;
        }
        res
    }

    async fn failed(&mut self, _a: &Attempt, e: &anyhow::Error, back: Duration) {
        self.log.line(&format!("peer session ended: {e:#}"));
        let back = if back.is_zero() && self.extra_backoff == 0 { back } else { back + Duration::from_secs(std::mem::take(&mut self.extra_backoff)) };
        if !back.is_zero() {
            self.log.line(&format!("backoff {} s (the executor goes on with blocks already on disk)", back.as_secs()));
            self.sleep_pumping(back).await;
        }
    }

    fn stopped(&self) -> bool {
        self.stop
    }
}

impl Session {
    /// Highest accepted block: the light node's tip in light mode, the plain block store otherwise.
    fn top(&self) -> Option<(u64, crate::hash::B32)> {
        match &self.light {
            Some(l) => l.tip(),
            None => self.store.top(),
        }
    }

    /// Light mode: move the node's log lines (failures, refusals) into the session log, refresh status.json and the status
    /// endpoint, and write the checkpoint when `force` or every `status_every_secs`.
    fn light_flush(&mut self, force: bool) {
        let Some(l) = self.light.as_mut() else { return };
        for line in l.drain_log() {
            self.log.line(&line);
        }
        if force || self.last_status.elapsed().as_secs() >= self.cfg.status_every_secs {
            if let Err(e) = l.checkpoint() {
                self.log.line(&format!("light: ERROR checkpoint: {e:#}"));
            }
            let j = l.write_status();
            let hs = l.heights();
            crate::watcher_status::set_light(crate::watcher_status::Light {
                verified: hs.verified,
                finalized: hs.finalized,
                head: hs.head,
                tip_slot: hs.tip_slot,
                peer_head_slot: hs.peer_head_slot,
                report: serde_json::from_str(&j).unwrap_or(serde_json::Value::Null),
            });
            if let Ok(mut g) = self.status_json.lock() {
                *g = j;
            }
            let line = l.status_line();
            self.log.line(&line);
            self.last_status = std::time::Instant::now();
        }
    }

    /// Next event, translated. Gossip events are handled (and answered with Ignore) right here.
    async fn next_ev(&mut self) -> Ev {
        let ev = self.swarm.select_next_some().await;
        match ev {
            SwarmEvent::ConnectionEstablished { peer_id, .. } => {
                crate::watcher_status::peer_connected();
                Ev::Connected(peer_id)
            }
            SwarmEvent::ConnectionClosed { peer_id, num_established: 0, .. } => {
                crate::watcher_status::peer_disconnected();
                Ev::Closed(peer_id)
            }
            SwarmEvent::OutgoingConnectionError { error, .. } => Ev::DialFailed(format!("{error}")),
            SwarmEvent::Behaviour(b) => match b {
                FollowBehaviourEvent::Identify(identify::Event::Received { peer_id, info, .. }) => Ev::Identified {
                    peer: peer_id,
                    agent: info.agent_version,
                    proto: info.protocol_version,
                    protocols: info.protocols.iter().map(|p| p.to_string()).collect(),
                    listen: info.listen_addrs.clone(),
                },
                FollowBehaviourEvent::Status(request_response::Event::Message { message: Message::Response { request_id, response }, .. }) => {
                    Ev::Status { id: request_id, resp: Ok(response) }
                }
                FollowBehaviourEvent::Status(request_response::Event::OutboundFailure { request_id, error, .. }) => {
                    Ev::Status { id: request_id, resp: Err(error.to_string()) }
                }
                FollowBehaviourEvent::Blocks(request_response::Event::Message { message: Message::Response { request_id, response }, .. }) => {
                    Ev::Blocks { id: request_id, resp: Ok(response) }
                }
                FollowBehaviourEvent::Blocks(request_response::Event::OutboundFailure { request_id, error, .. }) => {
                    Ev::Blocks { id: request_id, resp: Err(error.to_string()) }
                }
                FollowBehaviourEvent::TdhLists(request_response::Event::Message { message: Message::Response { request_id, response }, .. }) => {
                    Ev::TdhLists { id: request_id, resp: Ok(response) }
                }
                FollowBehaviourEvent::TdhLists(request_response::Event::OutboundFailure { request_id, error, .. }) => {
                    Ev::TdhLists { id: request_id, resp: Err(error.to_string()) }
                }
                FollowBehaviourEvent::Gossip(g) => {
                    self.on_gossip(g);
                    Ev::Other
                }
                _ => Ev::Other,
            },
            _ => Ev::Other,
        }
    }

    fn on_gossip(&mut self, ev: gossipsub::Event) {
        match ev {
            gossipsub::Event::Message { propagation_source, message_id, message } => {
                let topic = message.topic.as_str().to_string();
                let short = topic_suffix(&topic).to_string();
                let verdict = if short == ChainTopic::Block.name() {
                    match BlockMessage::parse(&message.data) {
                        Ok(m) => match self.light.as_mut() {
                            Some(l) => {
                                let r = l.on_gossip_block(&m, &message.data);
                                format!("h{} light accepted={} failures={}", m.header.height, r.accepted, r.failures.len())
                            }
                            None => format!("h{} {:?}", m.header.height, check_block(&m, &self.keys)),
                        },
                        Err(_) => match (crate::light::compat::unsupported_raw(&message.data), self.light.as_mut()) {
                            (Some(why), Some(l)) => {
                                l.note_unsupported_format(None, &why, false);
                                format!("unsupported format: {why}")
                            }
                            _ => "unparsable".to_string(),
                        },
                    }
                } else {
                    "-".to_string()
                };
                self.sum.gossip_msgs += 1;
                self.light_flush(false);
                self.log.line(&format!("gossip topic={short} len={} id={} check={verdict} verdict=ignore", message.data.len(), hex::encode(message_id.0.as_slice())));
                if self.sum.gossip_msgs <= GOSSIP_STORE_CAP {
                    let _ = self.store.put_gossip(&short, &message_id.0, &message.data);
                }
                // The only validation result this program ever reports: Ignore (never Accept, so nothing is forwarded).
                if let Some(g) = self.swarm.behaviour_mut().gossip.as_mut() {
                    g.report_message_validation_result(&message_id, &propagation_source, MessageAcceptance::Ignore);
                }
            }
            gossipsub::Event::Subscribed { topic, .. } => self.log.line(&format!("gossip: a peer subscribed to {}", topic_suffix(topic.as_str()))),
            gossipsub::Event::Unsubscribed { topic, .. } => self.log.line(&format!("gossip: a peer unsubscribed from {}", topic_suffix(topic.as_str()))),
            _ => {}
        }
    }

    /// Remember the onion3 addresses a connected peer announces (identify `listen_addrs`) so that peers which moved can be dialed later.
    /// Passive: nothing is asked for and nothing is sent; clearnet addresses are ignored (Tor only).
    fn learn_onions(&mut self, listen: &[Multiaddr]) {
        for a in listen {
            let mut a = a.clone();
            if matches!(a.iter().last(), Some(libp2p::multiaddr::Protocol::P2p(_))) {
                a.pop();
            }
            if super::socks::onion_target(&a).is_some() && !self.learned.contains(&a) && self.learned.len() < MAX_LEARNED {
                self.learned.push(a);
                self.log.line("learned one more onion address from an identify record");
            }
        }
    }

    /// Run the executor's catch-up from the local raw store (no peer needed), one chunk, then let the event loop breathe. True when blocks were run.
    async fn pump_chunk(&mut self, max: usize) -> bool {
        let n = self.light.as_mut().map(|l| l.refetch_pump_local(max)).unwrap_or(0);
        if n > 0 {
            self.light_flush(false);
            tokio::task::yield_now().await;
        }
        n > 0
    }

    /// All of the catch-up that is on disk, chunk by chunk (before the first dial).
    async fn pump_local_all(&mut self) {
        while self.pump_chunk(crate::light::refetch::LOCAL_PER_CALL).await {}
        self.light_flush(true);
    }

    /// `tokio::time::sleep` that keeps running local catch-up chunks while it waits.
    async fn sleep_pumping(&mut self, dur: Duration) {
        let end = Instant::now() + dur;
        while Instant::now() < end {
            if !self.pump_chunk(crate::light::refetch::LOCAL_PER_CALL).await {
                // the background ledger replay is paced (it waits as long as its last step took): look again soon
                let step = if self.light.as_ref().is_some_and(|l| l.replay_active()) { Duration::from_millis(250) } else { Duration::from_secs(1) };
                tokio::time::sleep(end.saturating_duration_since(Instant::now()).min(step)).await;
            }
        }
    }

    /// Pump events until `f` returns a value. Fails on timeout or when `peer` disconnects. While it waits (a dial can take minutes over Tor) the
    /// executor's catch-up from blocks on disk goes on in small chunks, so a slow or failing peer never holds it back.
    async fn wait<T>(&mut self, peer: Option<PeerId>, dur: Duration, what: &str, mut f: impl FnMut(&Ev) -> Option<T>) -> Result<T> {
        let deadline = Instant::now() + dur;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let ev = match timeout(left.min(Duration::from_millis(100)), self.next_ev()).await {
                Ok(ev) => ev,
                Err(_) if left <= Duration::from_millis(100) => return Err(anyhow!("timed out waiting for {what}")),
                Err(_) => {
                    self.pump_chunk(16).await;
                    continue;
                }
            };
            if let Some(t) = f(&ev) {
                return Ok(t);
            }
            match ev {
                Ev::Closed(p) if Some(p) == peer => bail!("connection closed while waiting for {what}"),
                Ev::DialFailed(e) if peer.is_none() => bail!("dial failed: {e}"),
                _ => {}
            }
        }
    }

    /// Keep the connection (and gossip) alive for `dur`; ends early on Ctrl-C or when the peer goes away.
    async fn idle(&mut self, peer: PeerId, dur: Duration) -> Result<()> {
        let deadline = Instant::now() + dur;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Ok(());
            }
            tokio::select! {
                _ = tokio::signal::ctrl_c() => { self.stop = true; self.log.line("interrupted"); return Ok(()); }
                r = timeout(left.min(Duration::from_millis(100)), self.next_ev()) => match r {
                    Err(_) => { if left <= Duration::from_millis(100) { return Ok(()); } self.pump_chunk(16).await; }
                    Ok(Ev::Closed(p)) if p == peer => bail!("peer closed the connection"),
                    Ok(_) => {}
                }
            }
        }
    }

    async fn on_peer(&mut self, a: &Attempt) -> Result<()> {
        net::dial(&mut self.swarm, a.addr.clone(), self.cfg.clearnet)?;
        let peer = self.wait(None, DIAL_WAIT, "the connection", |e| if let Ev::Connected(p) = e { Some(*p) } else { None }).await?;
        crate::watcher_status::set_transport(a.kind.is_direct());
        // Which way worked, with the machine's index only: no IP, onion or PeerId in the log.
        self.log.line(&format!("connected (Noise + yamux), transport that worked: {}", a.describe()));
        let (agent, proto, protocols, listen) = self
            .wait(Some(peer), IDENTIFY_WAIT, "identify", |e| match e {
                Ev::Identified { peer: p, agent, proto, protocols, listen } if *p == peer => Some((agent.clone(), proto.clone(), protocols.clone(), listen.clone())),
                _ => None,
            })
            .await?;
        self.learn_onions(&listen);
        let expected = self.cfg.tags.expected_identify_protocols();
        let missing: Vec<&str> = expected.iter().filter(|e| !protocols.contains(e)).map(|e| e.rsplit('/').next().unwrap_or("?")).collect();
        self.log.line(&format!(
            "identify: agent={agent} protocol_version={proto} protocols={} expected_found={}/{} missing={missing:?}",
            protocols.len(),
            expected.len() - missing.len(),
            expected.len()
        ));
        for p in &protocols {
            self.log.line(&format!("identify protocol {p}"));
        }
        if proto != self.cfg.tags.identify_protocol_version() {
            let why = format!("peer protocol_version {proto} differs from this build's {}", self.cfg.tags.identify_protocol_version());
            crate::watcher_status::set_protocol_unsupported(&why);
            bail!("needs update: identify {why}; stopping (docs/FOLLOWER.md section 6 step 3)");
        }
        if self.cfg.stage == Stage::Identify {
            if !missing.is_empty() {
                self.log.line("identify list differs from the 12 expected ids: stop and report");
            }
            return Ok(());
        }
        self.peer_tdh_lists = !missing.contains(&"chain-tdh-lists");
        if !self.peer_tdh_lists {
            self.log.line("the peer does not list chain-tdh-lists: the TDH day lists are not fetched from it");
        }
        if missing.iter().any(|m| matches!(*m, "chain-status" | "chain-blocks")) {
            let why = format!("peer does not offer chain-status or chain-blocks in the versions this build speaks (missing {missing:?}, peer lists {} protocols)", protocols.len());
            crate::watcher_status::set_protocol_unsupported(&why);
            bail!("needs update: {why}");
        }

        let st = self.poll_status(peer).await?;
        self.sum.head = Some(st.head_slot());
        if let Some(l) = self.light.as_mut() {
            l.peer_head_slot = Some(st.head_slot());
        }
        if self.cfg.stage == Stage::Status {
            return Ok(());
        }
        if self.cfg.stage == Stage::Blocks {
            let start = self.cfg.start_height.unwrap_or_else(|| st.head_slot().saturating_sub(self.cfg.count as u64 - 1).max(1));
            let n = self.fetch(peer, start).await?;
            self.log.line(&format!("blocks stage: {n} blocks stored"));
            return Ok(());
        }
        self.follow(peer, st).await
    }

    async fn poll_status(&mut self, peer: PeerId) -> Result<Status> {
        let id = net::send_status(&mut self.swarm, &peer)?;
        let resp = self.wait(Some(peer), REQUEST_WAIT, "chain-status", |e| if let Ev::Status { id: i, resp } = e { (*i == id).then(|| resp.clone()) } else { None }).await?;
        let raw = resp.map_err(|e| anyhow!("chain-status failed: {e}"))?;
        let _ = self.store.put_raw("status", &raw);
        let st = match status::decode_response(&raw) {
            Ok(st) => st,
            Err(e) => {
                if let Some(u) = e.downcast_ref::<crate::light::compat::Unsupported>() {
                    crate::watcher_status::set_protocol_unsupported(&u.0);
                    self.log.line(&format!("NEEDS UPDATE: peer answers chain-status in a format this build does not read: {}", u.0));
                }
                return Err(e);
            }
        };
        // Head slot and head root are public chain data.
        self.log.line(&format!("status: head slot {} head root {}", st.head_slot(), hex_short(st.head_root())));
        Ok(st)
    }

    /// One by-range request from `start`, then verify and store. Returns the number of blocks stored.
    /// Ask the peer for its head block (by-range start is a slot) to learn the network's real tip height, at most once a minute.
    /// One passive request, answer parsed and dropped; failures are ignored.
    async fn probe_tip(&mut self, peer: PeerId, head_slot: u64) {
        if self.last_tip_probe.is_some_and(|t| t.elapsed() < Duration::from_secs(60)) {
            return;
        }
        self.last_tip_probe = Some(std::time::Instant::now());
        let req = BlocksRequest::ByRange { start: head_slot, count: 1 };
        let Ok(id) = net::send_blocks(&mut self.swarm, &peer, &req) else { return };
        let Ok(resp) = self.wait(Some(peer), REQUEST_WAIT, "chain-blocks", |e| if let Ev::Blocks { id: i, resp } = e { (*i == id).then(|| resp.clone()) } else { None }).await else { return };
        let Ok(raw) = resp else { return };
        if let Ok(items) = BlocksResponse::decode_frame(&raw) {
            if let Ok(b) = items.parse_linked() {
                if let Some(x) = b.last() {
                    crate::watcher_status::set_network_height(x.header.height);
                }
            }
        }
    }

    /// One passive by-range request for the blocks the executor level needs again (`light::refetch`: bounded, rate limited, answers authenticated against
    /// the verified header log). Nothing is stored in the chain store and nothing is published.
    async fn refetch_step(&mut self, peer: PeerId, behind: bool) {
        let Some((start, count)) = self.light.as_mut().and_then(|l| l.refetch_next()) else {
            self.backfill_step(peer, behind).await;
            return;
        };
        let req = BlocksRequest::ByRange { start, count: count as u16 };
        let Ok(id) = net::send_blocks(&mut self.swarm, &peer, &req) else {
            if let Some(l) = self.light.as_mut() {
                l.refetch_error("could not send the request");
            }
            return;
        };
        let resp = self.wait(Some(peer), REQUEST_WAIT, "chain-blocks", |e| if let Ev::Blocks { id: i, resp } = e { (*i == id).then(|| resp.clone()) } else { None }).await;
        let Some(l) = self.light.as_mut() else { return };
        match resp {
            Ok(Ok(raw)) => match BlocksResponse::decode_frame(&raw) {
                Ok(items) => {
                    // keep the answer in the same raw store the live follower writes (`chain/raw`), so a later catch-up finds these heights locally
                    if let (false, Some(h)) = (items.0.is_empty(), l.refetch_next_height()) {
                        let _ = self.store.put_raw(&format!("blocks-{h}-{count}"), &raw);
                    }
                    let Some(l) = self.light.as_mut() else { return };
                    l.refetch_deliver(&items.0)
                }
                Err(e) => l.refetch_error(&format!("{e:#}")),
            },
            Ok(Err(e)) => l.refetch_error(&e),
            Err(e) => l.refetch_error(&format!("{e:#}")),
        }
    }

    /// One passive `chain-tdh-lists` request for the day lists the ledger check needs (`light::tdh_fetch`: at most one every few seconds, one chunk each, the wallet list only).
    /// The answer is checked against the root of the on-chain item before anything is stored. A failure is the fetch's to count (it ends a day's attempt after three, never the connection).
    async fn tdh_step(&mut self, peer: PeerId, behind: bool) {
        if !self.peer_tdh_lists {
            return;
        }
        let Some(req) = self.light.as_mut().and_then(|l| l.tdh_next(behind)) else { return };
        let resp = match net::send_tdh_lists(&mut self.swarm, &peer, &req) {
            Ok(id) => match self.wait(Some(peer), REQUEST_WAIT, "chain-tdh-lists", |e| if let Ev::TdhLists { id: i, resp } = e { (*i == id).then(|| resp.clone()) } else { None }).await {
                Ok(r) => r,
                Err(e) => Err(format!("{e:#}")),
            },
            Err(e) => Err(format!("{e:#}")),
        };
        if let Some(l) = self.light.as_mut() {
            l.tdh_deliver(&req, resp);
            for line in l.drain_log() {
                self.log.line(&line);
            }
        }
    }

    /// One passive by-range request for the contents of verified blocks that are not saved on this computer (`light::bodies::Backfill`). Only while the node is at
    /// the tip, one request per few seconds, answers authenticated against the verified header log before they are stored. Nothing is published.
    async fn backfill_step(&mut self, peer: PeerId, behind: bool) {
        let Some((start, count)) = self.light.as_mut().and_then(|l| l.backfill_next(behind)) else { return };
        let req = BlocksRequest::ByRange { start, count: count as u16 };
        let Ok(id) = net::send_blocks(&mut self.swarm, &peer, &req) else {
            if let Some(l) = self.light.as_mut() {
                l.backfill_error();
            }
            return;
        };
        let resp = self.wait(Some(peer), REQUEST_WAIT, "chain-blocks", |e| if let Ev::Blocks { id: i, resp } = e { (*i == id).then(|| resp.clone()) } else { None }).await;
        let Some(l) = self.light.as_mut() else { return };
        match resp.map(|r| r.map_err(|e| anyhow::anyhow!(e)).and_then(|raw| Ok(BlocksResponse::decode_frame(&raw)?))) {
            Ok(Ok(items)) => l.backfill_deliver(&items.0),
            _ => l.backfill_error(),
        }
    }

    /// The network's block above our tip does not build on our tip: ask the peer for its blocks from a little below our tip and let the node decide
    /// (`LightNode::fork_resolve`). Ok(true) when the verifier went back and the follower should fetch from there.
    async fn resolve_fork(&mut self, peer: PeerId) -> Result<bool> {
        let Some(slot) = self.light.as_mut().and_then(|l| l.fork_probe_slot()) else { return Ok(false) };
        // The peer answers from its own batch boundary and at most `count` blocks, so one answer may end below our tip: go on from the last block until the run
        // contains the network's block above our tip (bounded).
        let tip_h = self.light.as_ref().and_then(|l| l.tip()).map(|t| t.0).unwrap_or(0);
        let mut run: Vec<BlockMessage> = vec![];
        let mut start = slot;
        for _ in 0..6 {
            let req = BlocksRequest::ByRange { start, count: 32 };
            let id = net::send_blocks(&mut self.swarm, &peer, &req)?;
            let resp = self.wait(Some(peer), REQUEST_WAIT, "chain-blocks", |e| if let Ev::Blocks { id: i, resp } = e { (*i == id).then(|| resp.clone()) } else { None }).await?;
            let raw = resp.map_err(|e| anyhow!("chain-blocks failed: {e}"))?;
            let items = BlocksResponse::decode_frame(&raw)?;
            let got = items.parse_linked()?;
            let before = run.len();
            for m in got {
                match run.last() {
                    None => run.push(m),
                    Some(l) if m.header.height == l.header.height + 1 && m.header.parent == l.root => run.push(m),
                    Some(_) => {}
                }
            }
            let Some(last) = run.last() else { break };
            if run.len() == before || last.header.height > tip_h {
                break;
            }
            start = last.header.slot + 1;
        }
        ensure!(!run.is_empty(), "the peer answered no blocks for slot {slot}");
        let Some(l) = self.light.as_mut() else { return Ok(false) };
        let rep = l.fork_resolve(&run)?;
        for line in l.drain_log() {
            self.log.line(&line);
        }
        self.log.line(&format!("blocks: switched branch: old tip {} ({}), common block at height {}, verifier back at {}{}", rep.old_tip.0, hex_short(&rep.old_tip.1), rep.ancestor, rep.resumed_at, if rep.reexec { ", executor reseeded" } else { "" }));
        self.light_flush(true);
        Ok(true)
    }

    async fn fetch(&mut self, peer: PeerId, start: u64) -> Result<usize> {
        // The peer's by-range `start` is a SLOT, not a height: it answers from the first block whose slot is >= start (slots run ahead of
        // heights, so asking for height+1 made it answer from far below, e.g. 42428 for a request of 46423). With a verified tip, ask for
        // the slot after it, which makes the answer start at the next height.
        let req_start = match (&self.light, start) {
            (Some(l), s) if s > 0 => l.tip_slot().map(|t| t + 1).unwrap_or(s),
            _ => start,
        };
        let req = BlocksRequest::ByRange { start: req_start, count: self.cfg.count };
        let id = net::send_blocks(&mut self.swarm, &peer, &req)?;
        let resp = self.wait(Some(peer), REQUEST_WAIT, "chain-blocks", |e| if let Ev::Blocks { id: i, resp } = e { (*i == id).then(|| resp.clone()) } else { None }).await?;
        let raw = resp.map_err(|e| anyhow!("chain-blocks failed: {e}"))?;
        self.store.put_raw(&format!("blocks-{start}-{}", self.cfg.count), &raw)?;
        self.ingest(&raw, start)
    }

    /// Decode a `chain-blocks` answer, check linkage and every block, store what passes.
    fn ingest(&mut self, raw: &[u8], start: u64) -> Result<usize> {
        let items = BlocksResponse::decode_frame(raw)?;
        ensure!(items.0.len() <= self.cfg.count as usize, "peer returned {} blocks for a request of {}", items.0.len(), self.cfg.count);
        // Records in a version this build does not read are not an error of the peer: stop there, say why, keep running.
        for (i, r) in items.0.iter().enumerate() {
            if let Some(why) = crate::light::compat::unsupported_raw(r) {
                let h = start + i as u64;
                self.log.line(&format!("blocks: item {i} (about height {h}) is in a format this build does not read: {why}"));
                if let Some(l) = self.light.as_mut() {
                    // the blocks before it are still good: verify them, then stop at the unreadable one
                    let good = items.0[..i].to_vec();
                    let parsed = BlocksResponse(good.clone()).parse_linked().unwrap_or_default();
                    let mut stored = 0;
                    for (m, raw) in parsed.iter().zip(&good) {
                        let rep = l.on_chain_block(m, raw);
                        if rep.duplicate {
                            continue;
                        }
                        if !rep.accepted {
                            break;
                        }
                        self.sum.verified += 1;
                        stored += 1;
                    }
                    l.note_unsupported_format(Some(h), &why, true);
                    self.light_flush(false);
                    return Ok(stored);
                }
                crate::watcher_status::set_protocol_unsupported(&why);
                bail!("needs update: {why}");
            }
        }
        let blocks = items.parse_linked()?;
        if blocks.is_empty() {
            self.log.line(&format!("blocks: empty answer for start {start}"));
            return Ok(0);
        }
        ensure!(blocks.windows(2).all(|w| w[1].header.height == w[0].header.height + 1), "heights in the answer are not consecutive");
        // A peer may answer from below the requested height (it starts at its own batch boundary). The blocks are consecutive, so drop the
        // leading ones we already have or did not ask for and use the rest; only an answer that ends before `start` is useless.
        let skip = start.saturating_sub(blocks[0].header.height) as usize;
        if skip > 0 {
            self.log.line(&format!("blocks: answer starts at {} below the requested {start}, dropping its first {skip} block(s)", blocks[0].header.height));
            if skip >= blocks.len() {
                return Ok(0);
            }
        }
        let blocks = &blocks[skip..];
        let raws = &items.0[skip..];
        let first = &blocks[0];
        ensure!(first.header.height >= start, "answer starts at {} below the requested {start}", first.header.height);
        if let Some((th, troot)) = self.top() {
            if start == th + 1 {
                if !(first.header.height == start && first.header.parent == troot) {
                    // Not a misbehaving peer: the network's block at this height builds on another block than the one we hold as our tip (a competing block
                    // of the previous height won). The verifier follows one linear chain and cannot switch branches, so say so plainly (once per episode)
                    // and let the caller wait for the next poll instead of counting a failure that drops the connection.
                    return Err(ForkAtTip(format!(
                        "the network's block {start} builds on {} but this node's tip (height {}) is {}: a competing block won at height {}; the node switches to the network's branch when it can (a fork at most 8 blocks deep, above the finalized height)",
                        hex_short(&first.header.parent), th, hex_short(&troot), th
                    ))
                    .into());
                }
            }
        } else {
            self.log.line("blocks: store was empty, the first block is not anchored to an earlier one");
        }
        let mut stored = 0;
        if self.light.is_some() {
            for (m, raw) in blocks.iter().zip(raws) {
                let l = self.light.as_mut().expect("light");
                let rep = l.on_chain_block(m, raw);
                if rep.duplicate {
                    continue;
                }
                if !rep.accepted {
                    match &rep.unsupported {
                        Some(w) => self.log.line(&format!("block {} NOT PROCESSED (needs update: {w}); later blocks of this answer are dropped", m.header.height)),
                        None => {
                            self.sum.rejected += 1;
                            self.log.line(&format!("block {} REFUSED by the verifier; later blocks of this answer are dropped", m.header.height));
                        }
                    }
                    break;
                }
                self.sum.verified += 1;
                stored += 1;
                crate::watcher_status::note_block(m);
            }
            self.light_flush(false);
            return Ok(stored);
        }
        for (m, raw) in blocks.iter().zip(raws) {
            let v = check_block(m, &self.keys);
            match &v {
                Verdict::Bad(why) => {
                    self.sum.rejected += 1;
                    self.log.line(&format!("block {} REJECTED: {why}; later blocks of this answer are dropped", m.header.height));
                    break;
                }
                Verdict::NoKey => self.sum.unsigned += 1,
                Verdict::Verified => self.sum.verified += 1,
            }
            self.store.put(m, raw, &v)?;
            stored += 1;
            self.log.line(&format!("block {} slot {} root {} {v:?}", m.header.height, m.header.slot, hex_short(&m.root)));
        }
        Ok(stored)
    }

    async fn follow(&mut self, peer: PeerId, mut st: Status) -> Result<()> {
        let mut fails = 0u32;
        loop {
            self.sum.polls += 1;
            // Catch up: one request in flight, `count` blocks each, paced.
            let rounds = if self.light.is_some() { u32::MAX } else { MAX_CATCHUP_REQUESTS };
            for _ in 0..rounds {
                self.probe_tip(peer, st.head_slot()).await;
                let top = self.top().map(|t| t.0);
                // `head_slot` is a slot and slots have gaps (the archive: height 39199 at slot 43144), so compare slots with slots.
                let behind = match &self.light {
                    Some(l) => l.tip_slot().is_none_or(|t| st.head_slot() > t),
                    None => top.is_none_or(|t| st.head_slot() > t),
                };
                // a failed block with a kept snapshot above it: re-anchor even when no new block arrives
                if let Some(l) = self.light.as_mut() {
                    l.exec_tick();
                    for line in l.drain_log() {
                        self.log.line(&line);
                    }
                }
                self.refetch_step(peer, behind).await;
                self.tdh_step(peer, behind).await;
                if !behind {
                    if self.light.as_ref().is_some_and(|l| l.refetch_active() || l.backfill_active() || l.tdh_active()) {
                        let pace = self.cfg.catchup_pace;
                        self.idle(peer, pace).await?;
                        if self.stop {
                            return Ok(());
                        }
                        continue;
                    }
                    break;
                }
                let start = match top {
                    Some(t) => t + 1,
                    None if self.light.is_some() => 0,
                    None => self.cfg.start_height.unwrap_or_else(|| st.head_slot().saturating_sub(self.cfg.count as u64 - 1).max(1)),
                };
                match self.fetch(peer, start).await {
                    Ok(0) => break, // nothing new (or a rejected block): wait for the next poll
                    Ok(_) => fails = 0,
                    Err(e) if e.downcast_ref::<ForkAtTip>().is_some() => {
                        // not counted towards the three-failures rule: dropping and re-dialling the peer cannot help and only slows the catch-up of the executor
                        if self.sum.polls % 20 == 1 {
                            self.log.line(&format!("blocks: {e:#}"));
                        }
                        // try to switch to the network's branch (bounded, never below the finalized height); on success go on fetching from the common block
                        match self.resolve_fork(peer).await {
                            Ok(true) => {
                                crate::watcher_status::set_fork_stall(None);
                                fails = 0;
                                continue;
                            }
                            Ok(false) => {}
                            Err(why) => {
                                self.log.line(&format!("blocks: not switching branch: {why:#}"));
                                crate::watcher_status::set_fork_stall(Some(format!("{e:#}. Switching branch failed: {why:#}")));
                                break;
                            }
                        }
                        crate::watcher_status::set_fork_stall(Some(format!("{e:#}")));
                        break;
                    }
                    Err(e) => {
                        fails += 1;
                        self.log.line(&format!("blocks request failed ({fails} of {MAX_CONSECUTIVE_FAILURES}): {e:#}"));
                        if fails >= MAX_CONSECUTIVE_FAILURES {
                            bail!("three consecutive failures, dropping the connection");
                        }
                        break;
                    }
                }
                let pace = self.cfg.catchup_pace;
                self.idle(peer, pace).await?;
                if self.stop {
                    return Ok(());
                }
            }
            if self.stop || self.cfg.max_polls.is_some_and(|m| self.sum.polls >= m) {
                return Ok(());
            }
            self.idle(peer, Duration::from_secs(self.cfg.poll_secs)).await?;
            if self.stop {
                return Ok(());
            }
            match self.poll_status(peer).await {
                Ok(s) => {
                    st = s;
                    self.sum.head = Some(st.head_slot());
                    if let Some(l) = self.light.as_mut() {
                        l.peer_head_slot = Some(st.head_slot());
                    }
                    self.light_flush(false);
                    fails = 0;
                }
                Err(e) => {
                    fails += 1;
                    self.log.line(&format!("status poll failed ({fails} of {MAX_CONSECUTIVE_FAILURES}): {e:#}"));
                    if fails >= MAX_CONSECUTIVE_FAILURES {
                        bail!("three consecutive failures, dropping the connection");
                    }
                }
            }
        }
    }
}

/// Read a path argument and refuse forbidden ones (used by the CLI before `run`).
pub fn ensure_allowed(p: &Path) -> Result<()> {
    guard_path(p)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn socks_rules() {
        assert!(check_socks("127.0.0.1:9250".parse().unwrap()).is_ok());
        assert!(check_socks("127.0.0.1:9050".parse().unwrap()).is_err());
        assert!(check_socks("127.0.0.1:9150".parse().unwrap()).is_err());
        assert!(check_socks("10.0.0.2:9250".parse().unwrap()).is_err());
    }

    #[test]
    fn stage_order() {
        assert!(Stage::Identify < Stage::Status && Stage::Status < Stage::Blocks && Stage::Blocks < Stage::Follow);
        assert_eq!("follow".parse::<Stage>().unwrap(), Stage::Follow);
        assert!("x".parse::<Stage>().is_err());
    }
}
