//! Loopback test of `meme-node follow` (feature `live`): the real client stack (SOCKS5 transport, Noise, yamux, identify,
//! request-response, gossipsub) against a mock peer and a mock SOCKS5 proxy, both in this file and bound to 127.0.0.1.
//! No external network is touched. The "onion" address in the peers file is made up; the mock proxy checks that it
//! arrives as a domain name and forwards the tunnel to the mock peer.
#![cfg(feature = "live")]

use futures::StreamExt;
use libp2p::request_response::{self, Message, ProtocolSupport};
use libp2p::swarm::{NetworkBehaviour, SwarmEvent};
use libp2p::{gossipsub, identify, multiaddr::Protocol, noise, ping, tcp, yamux, Multiaddr, PeerId, SwarmBuilder};
use meme_node::follower::blocks::{BlockMessage, BlocksRequest, BlocksResponse};
use meme_node::follower::ids::{ChainProtocol, ChainTopic, NetworkTags, FOLLOWER_AGENT};
use meme_node::follower::live::codec::FrameCodec;
use meme_node::follower::live::net::protocol;
use meme_node::follower::live::run::{run, Config, Stage, Summary};
use meme_node::follower::status::{self, Status};
use meme_node::hash::unhex;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{copy_bidirectional, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// The mock plays an ordinary (official) validator, so it must use ordinary gossipsub: a default mesh and flood publish.
/// It must NOT reuse the follower's `gossip_behaviour` (mesh_n 0, flood_publish off): that is the follower's no-forward
/// hardening, and with it the mock itself has nobody to publish to. Only the wire protocol, validation mode and message id match.
fn mock_gossip(tags: &NetworkTags) -> gossipsub::Behaviour {
    let cfg = gossipsub::ConfigBuilder::default()
        .protocol_id(tags.chain_gossip_protocol(), gossipsub::Version::V1_1)
        .validation_mode(gossipsub::ValidationMode::Anonymous)
        .max_transmit_size(16693)
        .message_id_fn(|m| gossipsub::MessageId::from(meme_node::follower::ids::message_id(m.topic.as_str(), &m.data).to_vec()))
        .build()
        .unwrap();
    gossipsub::Behaviour::new(gossipsub::MessageAuthenticity::Anonymous, cfg).unwrap()
}

const FAKE_ONION: &str = "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx";

fn dump_blocks() -> Vec<Vec<u8>> {
    let txt = std::fs::read_to_string("testdata/blocks-dump.txt").unwrap();
    let mut v: Vec<(u64, Vec<u8>)> = txt
        .lines()
        .map(|l| {
            let j: serde_json::Value = serde_json::from_str(l).unwrap();
            let hdr = unhex(j["header"].as_str().unwrap()).unwrap();
            let body_len = j["body_len"].as_u64().unwrap() as usize;
            let body = unhex(j["body"].as_str().unwrap()).unwrap();
            let raw = BlockMessage::encode(&hdr, &body[..body_len - 2]);
            (BlockMessage::parse(&raw).unwrap().header.height, raw)
        })
        .filter(|(h, _)| (35170..=35190).contains(h))
        .collect();
    v.sort_by_key(|(h, _)| *h);
    assert_eq!(v.len(), 21);
    v.into_iter().map(|(_, r)| r).collect()
}

fn tmp(name: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("meme-follow-it-{name}-{}-{}", std::process::id(), meme_node::follower::store::now_ms()));
    std::fs::create_dir_all(&p).unwrap();
    p
}

// ---- mock SOCKS5 proxy -------------------------------------------------------------------------------------------

async fn mock_socks(target: SocketAddr, seen: Arc<Mutex<Vec<(String, u16)>>>) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else { return };
            let seen = seen.clone();
            tokio::spawn(async move {
                let mut g = [0u8; 3];
                s.read_exact(&mut g).await?;
                assert_eq!(g, [5, 1, 0]);
                s.write_all(&[5, 0]).await?;
                let mut h = [0u8; 5];
                s.read_exact(&mut h).await?;
                assert_eq!(h[..4], [5, 1, 0, 3], "the host must be sent as a domain name");
                let mut host = vec![0u8; h[4] as usize];
                s.read_exact(&mut host).await?;
                let mut port = [0u8; 2];
                s.read_exact(&mut port).await?;
                seen.lock().unwrap().push((String::from_utf8(host).unwrap(), u16::from_be_bytes(port)));
                let mut up = TcpStream::connect(target).await?;
                s.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
                copy_bidirectional(&mut s, &mut up).await?;
                std::io::Result::Ok(())
            });
        }
    });
    addr
}

// ---- mock peer ---------------------------------------------------------------------------------------------------

#[derive(NetworkBehaviour)]
struct Mock {
    identify: identify::Behaviour,
    ping: ping::Behaviour,
    status: request_response::Behaviour<FrameCodec>,
    blocks: request_response::Behaviour<FrameCodec>,
    gossip: gossipsub::Behaviour,
}

#[derive(Default)]
struct MockLog {
    /// "status" or "blocks:<start>:<count>" per request served.
    requests: Vec<String>,
    /// Messages the mock received on gossip: a well-behaved follower never publishes, so this stays 0.
    gossip_from_follower: usize,
    gossip_published: usize,
}

struct MockCfg {
    chain: Vec<Vec<u8>>,
    /// Blocks revealed at the first status request, then +`step` per further request.
    first: usize,
    step: usize,
    /// Status field E carries the head's slot (as on mainnet, where slots have gaps) instead of its height.
    slots: bool,
    /// Serve this height with its last byte flipped.
    tamper: Option<u64>,
    publish_gossip: bool,
}

async fn start_mock(cfg: MockCfg, log: Arc<Mutex<MockLog>>) -> (SocketAddr, PeerId) {
    let tags = NetworkTags::MAINNET;
    let mut swarm = SwarmBuilder::with_new_identity()
        .with_tokio()
        .with_tcp(tcp::Config::default(), noise::Config::new, yamux::Config::default)
        .unwrap()
        .with_behaviour(|kp| Mock {
            identify: identify::Behaviour::new(identify::Config::new(tags.identify_protocol_version(), kp.public()).with_agent_version("6529-validator/0.27.1".into())),
            ping: ping::Behaviour::default(),
            status: request_response::Behaviour::with_codec(FrameCodec::STATUS, [(protocol(&tags, ChainProtocol::Status), ProtocolSupport::Full)], Default::default()),
            blocks: request_response::Behaviour::with_codec(FrameCodec::BLOCKS, [(protocol(&tags, ChainProtocol::Blocks), ProtocolSupport::Full)], Default::default()),
            gossip: mock_gossip(&tags),
        })
        .unwrap()
        .with_swarm_config(|c| c.with_idle_connection_timeout(Duration::from_secs(60)))
        .build();
    swarm.behaviour_mut().gossip.subscribe(&gossipsub::IdentTopic::new(tags.chain_topic(ChainTopic::Block))).unwrap();
    swarm.listen_on("/ip4/127.0.0.1/tcp/0".parse().unwrap()).unwrap();
    let peer_id = *swarm.local_peer_id();
    let (tx, rx) = tokio::sync::oneshot::channel();
    let mut tx = Some(tx);
    tokio::spawn(async move {
        let mut revealed = cfg.first;
        let mut status_calls = 0usize;
        let mut subscribed = false;
        let mut gossip_next = 0usize;
        let mut tick = tokio::time::interval(Duration::from_millis(500));
        loop {
            tokio::select! {
                _ = tick.tick(), if subscribed && cfg.publish_gossip => {
                    let topic = gossipsub::IdentTopic::new(tags.chain_topic(ChainTopic::Block));
                    let data = cfg.chain[gossip_next % cfg.chain.len()].clone();
                    gossip_next += 1;
                    if swarm.behaviour_mut().gossip.publish(topic, data).is_ok() {
                        log.lock().unwrap().gossip_published += 1;
                    }
                }
                ev = swarm.select_next_some() => match ev {
                    SwarmEvent::NewListenAddr { address, .. } => {
                        if let Some(t) = tx.take() { let _ = t.send(address); }
                    }
                    SwarmEvent::Behaviour(MockEvent::Status(request_response::Event::Message { message: Message::Request { request, channel, .. }, .. })) => {
                        status::decode_request(&request).expect("an empty status request");
                        status_calls += 1;
                        if status_calls > 1 { revealed = (revealed + cfg.step).min(cfg.chain.len()); }
                        log.lock().unwrap().requests.push("status".into());
                        let head = BlockMessage::parse(&cfg.chain[revealed - 1]).unwrap();
                        let st = Status { a: 0, b: [7; 32], c: 0, d: head.root, e: if cfg.slots { head.header.slot } else { head.header.height }, f: 0 };
                        let _ = swarm.behaviour_mut().status.send_response(channel, status::encode_response(&st));
                    }
                    SwarmEvent::Behaviour(MockEvent::Blocks(request_response::Event::Message { message: Message::Request { request, channel, .. }, .. })) => {
                        let BlocksRequest::ByRange { start, count } = BlocksRequest::decode_frame(&request).expect("a valid blocks request") else { panic!("by-root request") };
                        log.lock().unwrap().requests.push(format!("blocks:{start}:{count}"));
                        let items: Vec<Vec<u8>> = cfg.chain[..revealed]
                            .iter()
                            .filter(|r| {
                                let h = BlockMessage::parse(r).unwrap().header.height;
                                h >= start && h < start + count as u64
                            })
                            .map(|r| {
                                let mut r = r.clone();
                                if cfg.tamper == Some(BlockMessage::parse(&r).unwrap().header.height) {
                                    let n = r.len() - 1;
                                    r[n] ^= 1;
                                }
                                r
                            })
                            .collect();
                        let _ = swarm.behaviour_mut().blocks.send_response(channel, BlocksResponse(items).encode_frame().unwrap());
                    }
                    SwarmEvent::Behaviour(MockEvent::Gossip(gossipsub::Event::Subscribed { .. })) => subscribed = true,
                    SwarmEvent::Behaviour(MockEvent::Gossip(gossipsub::Event::Message { .. })) => log.lock().unwrap().gossip_from_follower += 1,
                    _ => {}
                }
            }
        }
    });
    let a: Multiaddr = rx.await.unwrap();
    let port = a.iter().find_map(|p| if let Protocol::Tcp(p) = p { Some(p) } else { None }).unwrap();
    (SocketAddr::from(([127, 0, 0, 1], port)), peer_id)
}

struct Rig {
    cfg: Config,
    mock: Arc<Mutex<MockLog>>,
    socks_seen: Arc<Mutex<Vec<(String, u16)>>>,
    data: PathBuf,
}

/// Mock peer + mock proxy + a peers file with a made-up onion address pinned to the mock's PeerId.
async fn rig(name: &str, mc: MockCfg, stage: Stage) -> Rig {
    let mock = Arc::new(Mutex::new(MockLog::default()));
    let (peer_addr, peer_id) = start_mock(mc, mock.clone()).await;
    let socks_seen = Arc::new(Mutex::new(Vec::new()));
    let socks = mock_socks(peer_addr, socks_seen.clone()).await;
    let base = tmp(name);
    let peers = base.join("peers.txt");
    std::fs::write(&peers, format!("# made-up address, the mock proxy forwards it to the loopback peer\n/onion3/{FAKE_ONION}:6529/p2p/{peer_id}\n")).unwrap();
    let data = base.join("follower");
    let mut cfg = Config::new(socks, peers, data.clone());
    cfg.pubkeys = Some(PathBuf::from("testdata/validator-pubkeys.txt"));
    cfg.stage = stage;
    cfg.poll_floor_secs = 1;
    cfg.max_dials = 1;
    Rig { cfg, mock, socks_seen, data }
}

fn files(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(dir).map(|d| d.map(|e| e.unwrap().file_name().to_string_lossy().to_string()).collect()).unwrap_or_default();
    v.sort();
    v
}

fn session_log(data: &Path) -> String {
    let d = std::fs::canonicalize(data).unwrap().join("log");
    files(&d).iter().map(|f| std::fs::read_to_string(d.join(f)).unwrap()).collect()
}

fn assert_redacted(log: &str, onion_host: &str) {
    assert!(!log.contains(onion_host) && !log.contains("127.0.0.1") && !log.contains("12D3KooW"), "log leaks an address:\n{log}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn follows_a_growing_chain_end_to_end() {
    let chain = dump_blocks();
    let mut r = rig("follow", MockCfg { chain, first: 11, step: 5, tamper: None, publish_gossip: false, slots: false }, Stage::Follow).await;
    r.cfg.poll_secs = 1;
    r.cfg.max_polls = Some(3);
    let sum: Summary = tokio::time::timeout(Duration::from_secs(120), run(r.cfg.clone())).await.expect("follow run timed out").unwrap();

    // 11 + 5 + 5 blocks, every one verified (header, body root, proposal signature, RANDAO), none rejected.
    assert_eq!((sum.verified, sum.unsigned, sum.rejected), (21, 0, 0), "{sum:?}");
    assert_eq!(sum.top, Some(35190));
    assert_eq!(sum.head, Some(35190));

    let chain_dir = std::fs::canonicalize(&r.data).unwrap().join("chain");
    let stored = files(&chain_dir.join("blocks"));
    assert_eq!(stored.len(), 21);
    assert!(stored[0].starts_with("000000035170-") && stored[20].starts_with("000000035190-"));
    assert!(files(&chain_dir.join("unsigned")).is_empty());
    assert!(!files(&chain_dir.join("raw")).is_empty(), "raw responses are kept");

    // The mock saw only chain-status and by-range chain-blocks requests, polled at most once per poll, counts within the budget.
    let m = r.mock.lock().unwrap();
    assert!(m.requests.iter().all(|q| q == "status" || q.starts_with("blocks:")), "{:?}", m.requests);
    assert_eq!(m.requests.iter().filter(|q| *q == "status").count(), 3, "{:?}", m.requests);
    assert!(m.requests.iter().filter_map(|q| q.strip_prefix("blocks:")).all(|q| q.ends_with(":16")));
    // The first request starts a window below the head, later ones continue exactly after the stored top.
    assert!(m.requests.contains(&"blocks:35181:16".to_string()) && m.requests.contains(&"blocks:35186:16".to_string()), "{:?}", m.requests);
    assert_eq!(m.gossip_from_follower, 0);

    // The onion host reached the proxy as a name, on the virtual port.
    let seen = r.socks_seen.lock().unwrap();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0], (format!("{FAKE_ONION}.onion"), 6529));

    let log = session_log(&r.data);
    assert!(log.contains("identify: agent=6529-validator/0.27.1"), "{log}");
    assert!(log.contains("status: head slot 35180"));
    assert_redacted(&log, FAKE_ONION);
    // Re-running on the same data dir resumes after the stored top and fetches nothing new.
    let again = run(r.cfg.clone()).await.unwrap();
    assert_eq!((again.verified, again.top), (0, Some(35190)));
    let _ = FOLLOWER_AGENT;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn identify_and_status_stages_stop_early() {
    let chain = dump_blocks();
    let mut r = rig("identify", MockCfg { chain: chain.clone(), first: 11, step: 5, tamper: None, publish_gossip: false, slots: false }, Stage::Identify).await;
    let s = tokio::time::timeout(Duration::from_secs(60), run(r.cfg.clone())).await.unwrap().unwrap();
    assert_eq!((s.head, s.verified), (None, 0));
    assert!(r.mock.lock().unwrap().requests.is_empty(), "identify stage sends no request");

    r.cfg.stage = Stage::Status;
    let s = tokio::time::timeout(Duration::from_secs(60), run(r.cfg.clone())).await.unwrap().unwrap();
    assert_eq!((s.head, s.verified), (Some(35180), 0));
    assert_eq!(r.mock.lock().unwrap().requests, vec!["status".to_string()]);
    assert!(std::fs::read_dir(std::fs::canonicalize(&r.data).unwrap().join("chain/blocks")).unwrap().next().is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bad_block_is_rejected_and_not_stored() {
    let chain = dump_blocks();
    let mut r = rig("tamper", MockCfg { chain, first: 21, step: 0, tamper: Some(35175), publish_gossip: false, slots: false }, Stage::Blocks).await;
    r.cfg.start_height = Some(35170);
    let s = tokio::time::timeout(Duration::from_secs(60), run(r.cfg.clone())).await.unwrap().unwrap();
    // 35170..35174 verified; 35175 fails its body root; the blocks after it are dropped with it.
    assert_eq!((s.verified, s.rejected, s.top), (5, 1, Some(35174)), "{s:?}");
    let stored = files(&std::fs::canonicalize(&r.data).unwrap().join("chain/blocks"));
    assert_eq!(stored.len(), 5);
    assert!(session_log(&r.data).contains("REJECTED"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn blocks_without_keys_are_kept_apart_as_unsigned() {
    let chain = dump_blocks();
    let mut r = rig("nokeys", MockCfg { chain, first: 21, step: 0, tamper: None, publish_gossip: false, slots: false }, Stage::Blocks).await;
    r.cfg.pubkeys = None;
    r.cfg.start_height = Some(35170);
    r.cfg.count = 4;
    let s = tokio::time::timeout(Duration::from_secs(60), run(r.cfg.clone())).await.unwrap().unwrap();
    assert_eq!((s.verified, s.unsigned, s.rejected), (0, 4, 0));
    let c = std::fs::canonicalize(&r.data).unwrap().join("chain");
    assert!(files(&c.join("blocks")).is_empty());
    assert_eq!(files(&c.join("unsigned")).len(), 4);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gossip_is_logged_and_ignored_and_never_published() {
    let chain = dump_blocks();
    let mut r = rig("gossip", MockCfg { chain, first: 21, step: 0, tamper: None, publish_gossip: true, slots: false }, Stage::Follow).await;
    r.cfg.gossip = true;
    r.cfg.poll_secs = 8;
    r.cfg.max_polls = Some(1);
    r.cfg.start_height = Some(35170);
    let s = tokio::time::timeout(Duration::from_secs(120), run(r.cfg.clone())).await.unwrap().unwrap();
    assert!(s.gossip_msgs >= 1, "no gossip message arrived: {s:?}");
    let log = session_log(&r.data);
    assert!(log.contains("gossip topic=chain-block") && log.contains("verdict=ignore"), "{log}");
    assert!(!log.contains("verdict=accept"));
    assert!(!files(&std::fs::canonicalize(&r.data).unwrap().join("chain/gossip")).is_empty());
    assert_eq!(r.mock.lock().unwrap().gossip_from_follower, 0, "the follower must never publish");
}

#[tokio::test]
async fn refuses_unsafe_configuration_before_any_socket() {
    let base = tmp("refuse");
    let peers = base.join("peers.txt");
    std::fs::write(&peers, format!("/onion3/{FAKE_ONION}:6529\n")).unwrap();
    let socks: SocketAddr = "127.0.0.1:9250".parse().unwrap();
    let mk = |data: &str| Config::new(socks, peers.clone(), PathBuf::from(data));

    // Validator folder (and its tor dir), keys, signer and secrets.
    for d in ["/Users/x/Library/Application Support/6529-validator", "/Users/x/Library/Application Support/6529-validator/tor", "/x/keys", "/x/signer", "/x/secrets"] {
        let e = run(mk(d)).await.unwrap_err().to_string();
        assert!(e.contains("refusing"), "{d}: {e}");
    }
    // Default Tor ports and non-loopback proxies.
    let mut c = mk(base.join("d").to_str().unwrap());
    c.socks = "127.0.0.1:9050".parse().unwrap();
    assert!(run(c.clone()).await.is_err());
    c.socks = "127.0.0.1:9150".parse().unwrap();
    assert!(run(c.clone()).await.is_err());
    c.socks = "192.0.2.1:9250".parse().unwrap();
    assert!(run(c).await.is_err());
    // A clearnet address in the peers file.
    std::fs::write(&peers, "/ip4/127.0.0.1/tcp/4001\n").unwrap();
    assert!(run(mk(base.join("d").to_str().unwrap())).await.is_err());
    // Peers file with a forbidden component.
    let kp = base.join("keys");
    std::fs::create_dir_all(&kp).unwrap();
    std::fs::write(kp.join("peers.txt"), format!("/onion3/{FAKE_ONION}:6529\n")).unwrap();
    let mut c = mk(base.join("d").to_str().unwrap());
    c.peers_file = kp.join("peers.txt");
    assert!(run(c).await.is_err());
    // Nothing was created for the refused data dirs.
    assert!(!Path::new("/x/keys").exists());
}

/// Meme Watcher (light mode) through the real client stack: the archive's first blocks from genesis are pulled, verified by
/// the light verifier, a checkpoint is written, and a second run resumes from it without refetching. Needs MEME_DATA.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn light_mode_follows_verifies_and_resumes() {
    let Some(d) = std::env::var("MEME_DATA").ok().map(PathBuf::from).filter(|p| p.join("canonical-chain.txt").exists()) else {
        eprintln!("MEME_DATA not set: skipped");
        return;
    };
    let mut chain = Vec::new();
    meme_node::light::archive::for_each_canonical_until(&d, 120, |_, raw| {
        chain.push(raw);
        Ok(())
    })
    .unwrap();
    assert_eq!(chain.len(), 120);
    let mut r = rig("light", MockCfg { chain, first: 70, step: 50, tamper: None, publish_gossip: false, slots: true }, Stage::Follow).await;
    r.cfg.light = Some(meme_node::light::NodeCfg { checkpoint_every: 16, ..Default::default() });
    r.cfg.poll_secs = 1;
    r.cfg.max_polls = Some(3);
    r.cfg.catchup_pace = Duration::from_millis(50);
    let sum = tokio::time::timeout(Duration::from_secs(180), run(r.cfg.clone())).await.expect("light run timed out").unwrap();
    assert_eq!((sum.verified, sum.rejected, sum.top), (120, 0, Some(119)), "{sum:?}");
    let light = std::fs::canonicalize(&r.data).unwrap().join("light");
    let st: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(light.join("status.json")).unwrap()).unwrap();
    assert_eq!(st["height"], 119);
    assert_eq!(st["hard_refusals"], 0);
    assert_eq!(st["verify_failures"], 0, "{st}");
    assert!(light.join("checkpoint.json").exists() && light.join("headers.log").exists());
    // second run: resumes at 119, nothing new from the mock beyond the head
    let again = run(r.cfg.clone()).await.unwrap();
    assert_eq!((again.verified, again.top), (0, Some(119)), "{again:?}");
    let log = session_log(&r.data);
    assert!(log.contains("resumed from checkpoint at height 119"), "{log}");
    assert_redacted(&log, FAKE_ONION);
}
