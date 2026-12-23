//! The follower's libp2p stack: Noise + yamux over the Tor SOCKS5 transport (and, only when the direct-internet fallback is on, plain tcp and
//! tcp+tls+websocket for dialing a bootstrap peer's clearnet address; never a listener), identify, ping, three outbound-only
//! request-response protocols (`chain-status`, `chain-blocks`, `chain-tdh-lists`) and, only with `--gossip`, a gossipsub instance
//! that subscribes to the three chain topics and reports every message as Ignore. It keeps no mesh, emits no IHAVE and
//! serves no IWANT: nothing is re-broadcast, relayed or answered.
//!
//! Every send goes through the `send_*`, `subscribe` and `dial` functions at the bottom, and each of those calls
//! `policy::check` first. The request-response behaviours are registered `ProtocolSupport::Outbound`, so the follower
//! answers nothing; no listener is ever opened; nothing here publishes.
use super::codec::FrameCodec;
use super::socks::SocksTransport;
use crate::follower::blocks::BlocksRequest;
use crate::follower::ids::{ChainProtocol, ChainTopic, NetworkTags, FOLLOWER_AGENT};
use crate::follower::policy::{check, check_with, Action, Outbound};
use crate::follower::status;
use anyhow::{anyhow, bail, Result};
use libp2p::core::muxing::StreamMuxerBox;
use libp2p::core::upgrade::Version;
use libp2p::core::transport::OrTransport;
use futures::future::Either;
use libp2p::gossipsub::{self, IdentTopic, MessageId, ValidationMode};
use libp2p::request_response::{self, OutboundRequestId, ProtocolSupport};
use libp2p::swarm::behaviour::toggle::Toggle;
use libp2p::swarm::{NetworkBehaviour, Swarm};
use libp2p::{identify, identity, noise, ping, yamux, Multiaddr, PeerId, StreamProtocol, SwarmBuilder, Transport};
use std::net::SocketAddr;
use std::time::Duration;

#[derive(NetworkBehaviour)]
pub struct FollowBehaviour {
    pub identify: identify::Behaviour,
    pub ping: ping::Behaviour,
    pub status: request_response::Behaviour<FrameCodec>,
    pub blocks: request_response::Behaviour<FrameCodec>,
    pub tdh_lists: request_response::Behaviour<FrameCodec>,
    pub gossip: Toggle<gossipsub::Behaviour>,
}

pub fn protocol(tags: &NetworkTags, p: ChainProtocol) -> StreamProtocol {
    StreamProtocol::try_from_owned(tags.chain_protocol(p)).expect("protocol ids start with a slash")
}

pub fn gossip_behaviour(tags: &NetworkTags) -> Result<gossipsub::Behaviour> {
    let cfg = gossipsub::ConfigBuilder::default()
        .protocol_id(tags.chain_gossip_protocol(), gossipsub::Version::V1_1)
        .validation_mode(ValidationMode::Anonymous)
        .validate_messages()
        // The chain instance's largest payload cap plus framing, 16693 [BIN].
        .max_transmit_size(16693)
        // Eduardo's rule: send nothing the official validator could duplicate. No own mesh (no GRAFT, no forwarding),
        // no IHAVE gossip emission; IWANT cannot be served because every message is Ignored and so leaves the cache.
        .mesh_n(0)
        .mesh_n_low(0)
        .mesh_n_high(0)
        .mesh_outbound_min(0)
        .gossip_lazy(0)
        .gossip_factor(0.0)
        .flood_publish(false)
        .message_id_fn(|m| MessageId::from(crate::follower::ids::message_id(m.topic.as_str(), &m.data).to_vec()))
        .build()
        .map_err(|e| anyhow!("gossipsub config: {e}"))?;
    gossipsub::Behaviour::new(gossipsub::MessageAuthenticity::Anonymous, cfg).map_err(|e| anyhow!("gossipsub: {e}"))
}

type BoxErr = Box<dyn std::error::Error + Send + Sync>;

pub type FollowSwarm = Swarm<FollowBehaviour>;

/// Build the swarm. `socks` is the follower's own Tor SOCKS5 listener. With `direct` the swarm can also dial a clearnet tcp or tcp+tls+websocket
/// address (the fallback of `dialplan`); `dial` below decides what is ever dialed, and nothing listens either way.
pub fn build_swarm(keypair: identity::Keypair, socks: SocketAddr, gossip: bool, tags: NetworkTags, direct: bool) -> Result<FollowSwarm> {
    let swarm = (|| -> Result<FollowSwarm, BoxErr> {
        Ok(SwarmBuilder::with_existing_identity(keypair)
        .with_tokio()
        .with_other_transport(|kp| -> Result<_, BoxErr> {
            let tor = SocksTransport { proxy: socks }
                .upgrade(Version::V1)
                .authenticate(noise::Config::new(kp)?)
                .multiplex(yamux::Config::default())
                .map(|(p, m), _| (p, StreamMuxerBox::new(m)))
                .boxed();
            if !direct {
                return Ok(tor);
            }
            let tcp = || libp2p::tcp::tokio::Transport::new(libp2p::tcp::Config::default().nodelay(true));
            let plain = tcp()
                .upgrade(Version::V1)
                .authenticate(noise::Config::new(kp)?)
                .multiplex(yamux::Config::default())
                .map(|(p, m), _| (p, StreamMuxerBox::new(m)))
                .boxed();
            let mut ws = libp2p::websocket::Config::new(tcp());
            ws.set_tls_config(libp2p::websocket::tls::Config::client());
            let wss = ws
                .upgrade(Version::V1)
                .authenticate(noise::Config::new(kp)?)
                .multiplex(yamux::Config::default())
                .map(|(p, m), _| (p, StreamMuxerBox::new(m)))
                .boxed();
            let both = OrTransport::new(plain, wss).map(|e, _| match e { Either::Left(x) | Either::Right(x) => x }).boxed();
            Ok(OrTransport::new(tor, both).map(|e, _| match e { Either::Left(x) | Either::Right(x) => x }).boxed())
        })?
        .with_behaviour(|kp| -> Result<FollowBehaviour, BoxErr> {
            let rr = || request_response::Config::default().with_request_timeout(Duration::from_secs(60));
            let gossip = if gossip { Some(gossip_behaviour(&tags).map_err(|e| BoxErr::from(e.to_string()))?) } else { None };
            Ok(FollowBehaviour {
                identify: identify::Behaviour::new(
                    identify::Config::new(tags.identify_protocol_version(), kp.public()).with_agent_version(FOLLOWER_AGENT.to_string()),
                ),
                ping: ping::Behaviour::default(),
                // Outbound only: this peer never serves a request.
                status: request_response::Behaviour::with_codec(FrameCodec::STATUS, [(protocol(&tags, ChainProtocol::Status), ProtocolSupport::Outbound)], rr()),
                blocks: request_response::Behaviour::with_codec(FrameCodec::BLOCKS, [(protocol(&tags, ChainProtocol::Blocks), ProtocolSupport::Outbound)], rr()),
                tdh_lists: request_response::Behaviour::with_codec(FrameCodec::TDH_LISTS, [(protocol(&tags, ChainProtocol::TdhLists), ProtocolSupport::Outbound)], rr()),
                gossip: gossip.into(),
            })
        })?
        .with_swarm_config(|c| c.with_idle_connection_timeout(Duration::from_secs(300)))
        .build())
    })()
    .map_err(|e| anyhow!("swarm: {e}"))?;
    Ok(swarm)
}

// ---- the policy-gated actions: the only places that touch the swarm's send side -----------------------------------

fn gate(a: Action) -> Result<()> {
    let v = check(a);
    if !v.allowed {
        bail!("policy refuses {a:?}: {}", v.why);
    }
    Ok(())
}

/// Dial one address: an onion3 address through Tor, or (only with `direct`, the switch) one of a bootstrap peer's own `/ip4/<ip>/tcp/<port>`
/// or `.../tcp/<port>/tls/ws` addresses over the normal internet. A `/p2p/<id>` suffix pins the PeerId.
pub fn dial(swarm: &mut FollowSwarm, addr: Multiaddr, direct: bool) -> Result<()> {
    if super::socks::onion_target(&addr).is_some() {
        gate(Action::DialOnion)?;
    } else {
        match super::dialplan::classify(&addr) {
            Some(k) if k.is_direct() => {
                let v = check_with(Action::DialClearnet, direct);
                if !v.allowed {
                    bail!("policy refuses {:?}: {}", Action::DialClearnet, v.why);
                }
            }
            _ => {
                gate(Action::DialClearnet)?;
                bail!("not a dialable address");
            }
        }
    }
    swarm.dial(addr)?;
    Ok(())
}

/// One `chain-status` request (empty frame).
pub fn send_status(swarm: &mut FollowSwarm, peer: &PeerId) -> Result<OutboundRequestId> {
    gate(Action::Request(Outbound::ChainStatus))?;
    Ok(swarm.behaviour_mut().status.send_request(peer, status::encode_request()))
}

/// One `chain-blocks` request. Only the by-range form is used by the follower.
pub fn send_blocks(swarm: &mut FollowSwarm, peer: &PeerId, req: &BlocksRequest) -> Result<OutboundRequestId> {
    gate(Action::Request(Outbound::ChainBlocks))?;
    Ok(swarm.behaviour_mut().blocks.send_request(peer, req.encode_frame()?))
}

/// One `chain-tdh-lists` request (41 bytes): a chunk of a TDH day's list; the answer is verified against the on-chain root by the caller (`light::tdh_fetch`).
pub fn send_tdh_lists(swarm: &mut FollowSwarm, peer: &PeerId, req: &crate::follower::tdh_lists::ListsRequest) -> Result<OutboundRequestId> {
    gate(Action::Request(Outbound::ChainTdhLists))?;
    Ok(swarm.behaviour_mut().tdh_lists.send_request(peer, req.encode_frame()))
}

/// Subscribe to one chain topic (passive receive). Fails when gossip was not switched on.
pub fn subscribe(swarm: &mut FollowSwarm, tags: &NetworkTags, t: ChainTopic) -> Result<()> {
    gate(Action::Subscribe(t))?;
    let g = swarm.behaviour_mut().gossip.as_mut().ok_or_else(|| anyhow!("gossip is off"))?;
    g.subscribe(&IdentTopic::new(tags.chain_topic(t))).map_err(|e| anyhow!("subscribe: {e}"))?;
    Ok(())
}

#[cfg(test)]
mod nofwd_tests {
    use super::*;
    #[test]
    fn gossip_config_builds_with_no_mesh_and_no_ihave() {
        gossip_behaviour(&NetworkTags::MAINNET).expect("config with zero mesh must validate");
    }
}
