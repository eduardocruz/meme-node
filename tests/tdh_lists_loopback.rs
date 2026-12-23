//! Loopback test of the `chain-tdh-lists` client: the real client swarm (`net::build_swarm`, the policy-gated `net::send_tdh_lists`) against a synthetic peer
//! that serves a made-up wallet list the way the official node does (`ServedList`: 256-entry chunks, sibling hashes, `00` for what it does not hold),
//! both bound to 127.0.0.1. The client side is `light::tdh_fetch::TdhFetch`, driven like `follower::live::run::tdh_step` drives it. No external network is touched.
#![cfg(feature = "live")]

use futures::StreamExt;
use libp2p::request_response::{self, Message, ProtocolSupport};
use libp2p::swarm::{NetworkBehaviour, SwarmEvent};
use libp2p::{identify, identity, multiaddr::Protocol, noise, ping, tcp, yamux, Multiaddr, PeerId, SwarmBuilder};
use meme_node::follower::ids::{ChainProtocol, NetworkTags};
use meme_node::follower::live::codec::FrameCodec;
use meme_node::follower::live::net::{self, FollowBehaviourEvent};
use meme_node::follower::tdh_lists::{Entry, ListKind, ListsRequest, ServedList};
use meme_node::light::tdh_fetch::{expand_dirs, DayItem, TdhFetch};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(NetworkBehaviour)]
struct Mock {
    identify: identify::Behaviour,
    ping: ping::Behaviour,
    tdh: request_response::Behaviour<FrameCodec>,
}

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Honest,
    /// Flips one byte of an entry in every answer.
    Tamper,
    /// Answers `00` to everything.
    NotHeld,
}

async fn start_mock(list: Arc<ServedList>, mode: Mode, seen: Arc<Mutex<Vec<ListsRequest>>>) -> (SocketAddr, PeerId) {
    let tags = NetworkTags::MAINNET;
    let mut swarm = SwarmBuilder::with_new_identity()
        .with_tokio()
        .with_tcp(tcp::Config::default(), noise::Config::new, yamux::Config::default)
        .unwrap()
        .with_behaviour(|kp| Mock {
            identify: identify::Behaviour::new(identify::Config::new(tags.identify_protocol_version(), kp.public())),
            ping: ping::Behaviour::default(),
            tdh: request_response::Behaviour::with_codec(FrameCodec::TDH_LISTS, [(net::protocol(&tags, ChainProtocol::TdhLists), ProtocolSupport::Full)], Default::default()),
        })
        .unwrap()
        .with_swarm_config(|c| c.with_idle_connection_timeout(Duration::from_secs(60)))
        .build();
    swarm.listen_on("/ip4/127.0.0.1/tcp/0".parse().unwrap()).unwrap();
    let id = *swarm.local_peer_id();
    let (tx, rx) = tokio::sync::oneshot::channel();
    let mut tx = Some(tx);
    tokio::spawn(async move {
        loop {
            match swarm.select_next_some().await {
                SwarmEvent::NewListenAddr { address, .. } => {
                    if let Some(t) = tx.take() {
                        let _ = t.send(address);
                    }
                }
                SwarmEvent::Behaviour(MockEvent::Tdh(request_response::Event::Message { message: Message::Request { request, channel, .. }, .. })) => {
                    // the request is exactly the 41 bytes the official node accepts
                    let req = ListsRequest::decode_payload(&request[4..]).expect("a valid 41-byte request");
                    assert_eq!(request.len(), 45);
                    seen.lock().unwrap().push(req.clone());
                    let frame = match mode {
                        Mode::Honest => list.answer_frame(&req),
                        Mode::NotHeld => meme_node::follower::frame::encode_frame(&[0], 0x5763).unwrap(),
                        Mode::Tamper => {
                            let mut f = list.answer_frame(&req);
                            f[4 + 2 + 53] ^= 1;
                            f
                        }
                    };
                    let _ = swarm.behaviour_mut().tdh.send_response(channel, frame);
                }
                _ => {}
            }
        }
    });
    let a: Multiaddr = rx.await.unwrap();
    let port = a.iter().find_map(|p| if let Protocol::Tcp(p) = p { Some(p) } else { None }).unwrap();
    (SocketAddr::from(([127, 0, 0, 1], port)), id)
}

fn wallet(i: u32) -> Entry {
    let mut w = [0u8; 20];
    w[16..].copy_from_slice(&i.to_be_bytes());
    Entry::Wallet { wallet: w, cid: [(i / 2 % 200) as u8 + 1; 32], identity_final: 5_000 + (i / 2) as u64, wallet_final: 100 + i as u64, n_wallets: 2 }
}

fn item(day: u32, root: [u8; 32], count: u32) -> Vec<u8> {
    let mut it = vec![0u8; 286];
    it[1] = 1;
    it[2..6].copy_from_slice(&day.to_be_bytes());
    it[94..126].copy_from_slice(&root);
    it[126..130].copy_from_slice(&count.to_be_bytes());
    it
}

/// Dial the mock with the real client swarm (direct fallback on, a loopback ip4/tcp address), then run `TdhFetch` over it until it has nothing more to ask.
async fn fetch(light: &std::path::Path, mock: SocketAddr, peer: PeerId, list: &ServedList, day: u32, n: u32, rounds: usize) -> TdhFetch {
    let key = identity::Keypair::generate_ed25519();
    let mut swarm = net::build_swarm(key, "127.0.0.1:1".parse().unwrap(), false, NetworkTags::MAINNET, true).unwrap();
    let addr: Multiaddr = format!("/ip4/127.0.0.1/tcp/{}/p2p/{peer}", mock.port()).parse().unwrap();
    net::dial(&mut swarm, addr, true).unwrap();
    loop {
        if let SwarmEvent::ConnectionEstablished { .. } = swarm.select_next_some().await {
            break;
        }
    }
    let mut f = TdhFetch::open(light);
    f.no_pace = true;
    f.insert_item_for_tests(DayItem::parse(&item(day, list.root, n), 46_363).unwrap());
    for _ in 0..rounds {
        let Some(req) = f.next_request(Instant::now()) else { break };
        let id = net::send_tdh_lists(&mut swarm, &peer, &req).unwrap();
        let resp = tokio::time::timeout(Duration::from_secs(20), async {
            loop {
                match swarm.select_next_some().await {
                    SwarmEvent::Behaviour(FollowBehaviourEvent::TdhLists(request_response::Event::Message { message: Message::Response { request_id, response }, .. })) if request_id == id => return Ok(response),
                    SwarmEvent::Behaviour(FollowBehaviourEvent::TdhLists(request_response::Event::OutboundFailure { request_id, error, .. })) if request_id == id => return Err(error.to_string()),
                    _ => {}
                }
            }
        })
        .await
        .unwrap_or_else(|_| Err("timeout".into()));
        f.deliver(&req, resp, Instant::now());
    }
    f
}

fn tmp(n: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("tdhloop-{n}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[tokio::test(flavor = "multi_thread")]
async fn a_day_comes_over_the_real_stack_in_chunks_and_is_stored_verified() {
    let n = 1_000u32; // 4 chunks of 256
    let list = Arc::new(ServedList::new(ListKind::Wallets, (0..n).map(wallet).collect()));
    let seen = Arc::new(Mutex::new(vec![]));
    let (addr, peer) = start_mock(list.clone(), Mode::Honest, seen.clone()).await;
    let light = tmp("honest");
    let f = fetch(&light, addr, peer, &list, 20_788, n, 20).await;
    assert_eq!(f.have(), vec![20_788]);
    let reqs = seen.lock().unwrap().clone();
    assert_eq!(reqs.iter().map(|r| r.chunk).collect::<Vec<_>>(), vec![0, 1, 2, 3], "one request per chunk, in order, nothing else");
    assert!(reqs.iter().all(|r| r.day == 20_788 && r.kind == ListKind::Wallets && r.root == list.root));
    let dirs = expand_dirs(&[light.clone()]);
    assert!(dirs[0].ends_with("tdh/day-20788"));
    let t = std::fs::read_to_string(dirs[0].join("tdh-wallet-leaves-own-20788.json")).unwrap();
    assert!(t.contains("\"matches_chain_wallet_root\":true") && t.contains(&hex::encode(list.root)));
    let _ = std::fs::remove_dir_all(light);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_tampering_peer_and_a_peer_without_the_day_store_nothing() {
    let n = 600u32;
    let list = Arc::new(ServedList::new(ListKind::Wallets, (0..n).map(wallet).collect()));
    for (mode, why) in [(Mode::Tamper, "did not check out"), (Mode::NotHeld, "does not hold")] {
        let seen = Arc::new(Mutex::new(vec![]));
        let (addr, peer) = start_mock(list.clone(), mode, seen.clone()).await;
        let light = tmp(why.split(' ').next().unwrap());
        let f = fetch(&light, addr, peer, &list, 20_788, n, 20).await;
        assert!(f.have().is_empty());
        let rep = f.report(Instant::now());
        assert_eq!(rep.failed.len(), 1);
        assert!(rep.failed[0].reason.contains(why), "{:?}", rep.failed);
        assert_eq!(seen.lock().unwrap().len(), 1, "a failed day is not hammered: one request, then it waits");
        assert!(expand_dirs(&[light.clone()]).len() == 1, "no verified folder");
        let _ = std::fs::remove_dir_all(light);
    }
}
