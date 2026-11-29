//! Loopback archive peer for the Meme Watcher benchmark (docs/LIGHT-MODE.md): serves the archived canonical chain
//! (spec `spec/data`) over the real wire protocols on 127.0.0.1 behind a mock SOCKS5 proxy, in its own process so the
//! watcher's RSS is measured alone. Dev tool, not part of the product: it lives in `examples/` and needs `--features live`.
//! Usage: `loopback_archive_peer <spec/data dir>`; prints `SOCKS=<addr>` and `PEER=<id>`, then serves until killed.
use futures::StreamExt;
use libp2p::request_response::{self, Message, ProtocolSupport};
use libp2p::swarm::{NetworkBehaviour, SwarmEvent};
use libp2p::{gossipsub, identify, multiaddr::Protocol, noise, ping, tcp, yamux, Multiaddr, SwarmBuilder};
use meme_node::follower::blocks::{BlockMessage, BlocksRequest, BlocksResponse};
use meme_node::follower::ids::{ChainProtocol, NetworkTags};
use meme_node::follower::live::codec::FrameCodec;
use meme_node::follower::live::net::{gossip_behaviour, protocol};
use meme_node::follower::status::{self, Status};
use std::net::SocketAddr;
use std::time::Duration;
use tokio::io::{copy_bidirectional, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

#[derive(NetworkBehaviour)]
struct Mock {
    identify: identify::Behaviour,
    ping: ping::Behaviour,
    status: request_response::Behaviour<FrameCodec>,
    blocks: request_response::Behaviour<FrameCodec>,
    gossip: gossipsub::Behaviour,
}

async fn mock_socks(target: SocketAddr) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else { return };
            tokio::spawn(async move {
                let mut g = [0u8; 3];
                s.read_exact(&mut g).await?;
                s.write_all(&[5, 0]).await?;
                let mut h = [0u8; 5];
                s.read_exact(&mut h).await?;
                let mut host = vec![0u8; h[4] as usize];
                s.read_exact(&mut host).await?;
                let mut port = [0u8; 2];
                s.read_exact(&mut port).await?;
                let mut up = TcpStream::connect(target).await?;
                s.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
                copy_bidirectional(&mut s, &mut up).await?;
                std::io::Result::Ok(())
            });
        }
    });
    addr
}

#[tokio::main(flavor = "multi_thread", worker_threads = 4)]
async fn main() -> anyhow::Result<()> {
    let dir = std::env::args().nth(1).expect("usage: loopback_archive_peer <spec/data>");
    let mut chain: Vec<(u64, Vec<u8>)> = Vec::new();
    meme_node::light::archive::for_each_canonical(std::path::Path::new(&dir), |h, raw| {
        chain.push((h, raw));
        Ok(())
    })?;
    assert!(chain.iter().enumerate().all(|(i, c)| c.0 == i as u64), "canonical heights must be contiguous from 0");
    eprintln!("archive peer: {} blocks loaded", chain.len());
    let tags = NetworkTags::MAINNET;
    let mut swarm = SwarmBuilder::with_new_identity()
        .with_tokio()
        .with_tcp(tcp::Config::default(), noise::Config::new, yamux::Config::default)?
        .with_behaviour(|kp| Mock {
            identify: identify::Behaviour::new(identify::Config::new(tags.identify_protocol_version(), kp.public()).with_agent_version("6529-validator/0.27.1".into())),
            ping: ping::Behaviour::default(),
            status: request_response::Behaviour::with_codec(FrameCodec::STATUS, [(protocol(&tags, ChainProtocol::Status), ProtocolSupport::Full)], Default::default()),
            blocks: request_response::Behaviour::with_codec(FrameCodec::BLOCKS, [(protocol(&tags, ChainProtocol::Blocks), ProtocolSupport::Full)], Default::default()),
            gossip: gossip_behaviour(&tags).unwrap(),
        })?
        .with_swarm_config(|c| c.with_idle_connection_timeout(Duration::from_secs(600)))
        .build();
    swarm.listen_on("/ip4/127.0.0.1/tcp/0".parse()?)?;
    let peer_id = *swarm.local_peer_id();
    let (tx, rx) = tokio::sync::oneshot::channel::<Multiaddr>();
    let mut tx = Some(tx);
    tokio::spawn(async move {
        loop {
            match swarm.select_next_some().await {
                SwarmEvent::NewListenAddr { address, .. } => {
                    if let Some(t) = tx.take() {
                        let _ = t.send(address);
                    }
                }
                SwarmEvent::Behaviour(MockEvent::Status(request_response::Event::Message { message: Message::Request { channel, .. }, .. })) => {
                    let head = BlockMessage::parse(&chain[chain.len() - 1].1).unwrap();
                    let st = Status { a: 0, b: [7; 32], c: 0, d: head.root, e: head.header.slot, f: 0 };
                    let _ = swarm.behaviour_mut().status.send_response(channel, status::encode_response(&st));
                }
                SwarmEvent::Behaviour(MockEvent::Blocks(request_response::Event::Message { message: Message::Request { request, channel, .. }, .. })) => {
                    let Ok(BlocksRequest::ByRange { start, count }) = BlocksRequest::decode_frame(&request) else { continue };
                    let a = (start as usize).min(chain.len());
                    let b = (start as usize + count as usize).min(chain.len());
                    let items: Vec<Vec<u8>> = chain[a..b].iter().map(|c| c.1.clone()).collect();
                    let _ = swarm.behaviour_mut().blocks.send_response(channel, BlocksResponse(items).encode_frame().unwrap());
                }
                _ => {}
            }
        }
    });
    let a = rx.await?;
    let port = a.iter().find_map(|p| if let Protocol::Tcp(p) = p { Some(p) } else { None }).unwrap();
    let socks = mock_socks(SocketAddr::from(([127, 0, 0, 1], port))).await;
    println!("SOCKS={socks}");
    println!("PEER={peer_id}");
    loop {
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
}
