//! Protocol ids, topic names, identify string and gossip message id (NETWORK 5, 6, 13.1-13.2;
//! NETWORK-GOSSIP 2). Pure string and hash functions; no I/O.
use crate::hash::*;

/// Common prefix of every protocol id and topic [verified on probe identify records].
pub const PREFIX: &str = "/6529/validator/1/";

/// Mainnet 8-byte ChainTag [verified: recomputed from the anchor, `chain_tag`].
pub const MAINNET_CHAIN_TAG: [u8; 8] = [0x4b, 0x67, 0xba, 0x7b, 0x8c, 0x3e, 0x69, 0x71];
/// Mainnet 4-byte TDH-layer topic tag, first 4 bytes of `tdh_network_id` [verified].
pub const MAINNET_TOPIC_TAG: [u8; 4] = [0x25, 0xe6, 0xb1, 0x7a];

/// Agent string rule: `6529-validator/<version>`, at most 32 characters [BIN].
pub const AGENT_PREFIX: &str = "6529-validator/";
pub const AGENT_MAX: usize = 32;

/// Honest follower agent (a follower must not claim to be a validator build).
/// Whether peers reject unknown versions is [UNKNOWN].
pub const FOLLOWER_AGENT: &str = "6529-validator/0.0.1-follower";

pub fn check_agent(s: &str) -> bool {
    s.starts_with(AGENT_PREFIX) && s.len() > AGENT_PREFIX.len() && s.len() <= AGENT_MAX
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// `K(T("6529.ChainActivation.v1") || NETWORK_ID || block_root(height 0))`, the chain activation id [verified].
pub fn chain_activation_id(network_id: &B32, height0_block_root: &B32) -> B32 {
    k(&[&t("6529.ChainActivation.v1"), network_id, height0_block_root])
}

/// `ChainTag` = first 8 bytes of the activation id [verified].
pub fn chain_tag(network_id: &B32, height0_block_root: &B32) -> [u8; 8] {
    chain_activation_id(network_id, height0_block_root)[..8].try_into().unwrap()
}

/// TDH-layer network id `K(T("6529.Network.v1") || K(chain_id) || genesis)`; its first 4 bytes are the identify tag
/// and the general topic tag.
pub fn tdh_network_id_of(chain_id: &str, genesis: &B32) -> B32 {
    k(&[&t("6529.Network.v1"), &k(&[chain_id.as_bytes()]), genesis])
}

/// The mainnet TDH network id (`chain_id` "6529-validator-2") [verified].
pub fn tdh_network_id() -> B32 {
    tdh_network_id_of("6529-validator-2", &GENESIS)
}

/// The five chain request/response protocols the follower can speak, with their ids.
/// `{ChainTag}` form: `/6529/validator/1/{tag}/{name}` [verified on identify records].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChainProtocol {
    Blocks,
    Status,
    TdhLists,
    /// One-way pushed stream of committee votes; never opened by the follower.
    Votes,
    /// Rack keep verdicts; never used by the follower.
    Keep,
    /// Home-node block hand-off; never used by the follower.
    HomeBlock,
}

impl ChainProtocol {
    pub fn name(self) -> &'static str {
        match self {
            Self::Blocks => "chain-blocks",
            Self::Status => "chain-status",
            Self::TdhLists => "chain-tdh-lists",
            Self::Votes => "chain-votes",
            Self::Keep => "chain-keep",
            Self::HomeBlock => "chain-home-block",
        }
    }
}

/// Chain gossipsub topics (payload caps in NETWORK-GOSSIP 3.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChainTopic {
    Block,
    Tx,
    TdhAttest,
}

impl ChainTopic {
    pub const ALL: [ChainTopic; 3] = [Self::Block, Self::Tx, Self::TdhAttest];
    pub fn name(self) -> &'static str {
        match self {
            Self::Block => "chain-block",
            Self::Tx => "chain-tx",
            Self::TdhAttest => "chain-tdh-attest",
        }
    }
    /// Payload cap [BIN]: block 16384, tx 4 + 4*64 + 16384, attest 512.
    pub fn payload_cap(self) -> usize {
        match self {
            Self::Block => 16384,
            Self::Tx => 16644,
            Self::TdhAttest => 512,
        }
    }
}

/// General (legacy TDH cycle) topics; the follower does not subscribe to them (docs/FOLLOWER.md).
pub const GENERAL_TOPICS: [&str; 7] = ["votes", "grants", "certs", "reports", "evidence", "proofs", "releases"];

/// `sync/*` request/response protocols (no tag in the id).
pub const SYNC_PROTOCOLS: [&str; 5] = ["sync/votes", "sync/grants", "sync/objects", "sync/proofs", "sync/history"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetworkTags {
    pub chain_tag: [u8; 8],
    pub topic_tag: [u8; 4],
}

impl NetworkTags {
    pub const MAINNET: NetworkTags = NetworkTags { chain_tag: MAINNET_CHAIN_TAG, topic_tag: MAINNET_TOPIC_TAG };

    /// identify `protocol_version`: `/6529/validator/1/25e6b17a` [verified on 19 identify records].
    pub fn identify_protocol_version(&self) -> String {
        format!("{PREFIX}{}", hex(&self.topic_tag))
    }
    pub fn chain_protocol(&self, p: ChainProtocol) -> String {
        format!("{PREFIX}{}/{}", hex(&self.chain_tag), p.name())
    }
    /// Gossipsub protocol id of the chain instance [verified on identify records].
    pub fn chain_gossip_protocol(&self) -> String {
        format!("{PREFIX}{}/chain-gossip/1.2", hex(&self.chain_tag))
    }
    pub fn chain_topic(&self, t: ChainTopic) -> String {
        format!("{PREFIX}{}/{}", hex(&self.chain_tag), t.name())
    }
    /// The 12 chain and sync protocol ids a real peer lists in its identify record [verified, see the test below].
    pub fn expected_identify_protocols(&self) -> Vec<String> {
        let mut v: Vec<String> = [
            ChainProtocol::Keep,
            ChainProtocol::Status,
            ChainProtocol::Blocks,
            ChainProtocol::TdhLists,
            ChainProtocol::Votes,
            ChainProtocol::HomeBlock,
        ]
        .iter()
        .map(|p| self.chain_protocol(*p))
        .collect();
        v.push(self.chain_gossip_protocol());
        v.extend(SYNC_PROTOCOLS.iter().map(|s| format!("{PREFIX}{s}")));
        v
    }
    pub fn general_topic(&self, suffix: &str) -> String {
        format!("{PREFIX}{}/{suffix}", hex(&self.topic_tag))
    }
}

/// Gossip message id `keccak256(topic_string || data)[0..20]` [BIN, formula NOT yet confirmed
/// against a real IHAVE/IWANT].
pub fn message_id(topic: &str, data: &[u8]) -> [u8; 20] {
    k(&[topic.as_bytes(), data])[..20].try_into().unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;

    // Identify record of a real peer on mainnet (probe capture, protocols list), redacted to ids only.
    const CAPTURED_PROTOCOLS: [&str; 12] = [
        "/6529/validator/1/4b67ba7b8c3e6971/chain-keep",
        "/6529/validator/1/4b67ba7b8c3e6971/chain-status",
        "/6529/validator/1/4b67ba7b8c3e6971/chain-blocks",
        "/6529/validator/1/4b67ba7b8c3e6971/chain-tdh-lists",
        "/6529/validator/1/4b67ba7b8c3e6971/chain-gossip/1.2",
        "/6529/validator/1/4b67ba7b8c3e6971/chain-votes",
        "/6529/validator/1/4b67ba7b8c3e6971/chain-home-block",
        "/6529/validator/1/sync/history",
        "/6529/validator/1/sync/votes",
        "/6529/validator/1/sync/grants",
        "/6529/validator/1/sync/proofs",
        "/6529/validator/1/sync/objects",
    ];

    #[test]
    fn protocol_ids_match_captured_identify() {
        let n = NetworkTags::MAINNET;
        let mut ours: Vec<String> = [
            ChainProtocol::Keep,
            ChainProtocol::Status,
            ChainProtocol::Blocks,
            ChainProtocol::TdhLists,
            ChainProtocol::Votes,
            ChainProtocol::HomeBlock,
        ]
        .iter()
        .map(|p| n.chain_protocol(*p))
        .collect();
        ours.push(n.chain_gossip_protocol());
        ours.extend(SYNC_PROTOCOLS.iter().map(|s| format!("{PREFIX}{s}")));
        for c in CAPTURED_PROTOCOLS {
            assert!(ours.iter().any(|o| o == c), "{c}");
        }
        assert_eq!(ours.len(), CAPTURED_PROTOCOLS.len());
        assert_eq!(n.identify_protocol_version(), "/6529/validator/1/25e6b17a");
    }

    #[test]
    fn topics() {
        let n = NetworkTags::MAINNET;
        assert_eq!(n.chain_topic(ChainTopic::Block), "/6529/validator/1/4b67ba7b8c3e6971/chain-block");
        assert_eq!(n.chain_topic(ChainTopic::Tx), "/6529/validator/1/4b67ba7b8c3e6971/chain-tx");
        assert_eq!(n.chain_topic(ChainTopic::TdhAttest), "/6529/validator/1/4b67ba7b8c3e6971/chain-tdh-attest");
        assert_eq!(n.general_topic("votes"), "/6529/validator/1/25e6b17a/votes");
        assert_eq!(ChainTopic::Tx.payload_cap(), 4 + 4 * 64 + 16384);
    }

    #[test]
    fn tdh_network_id_and_tags_verified() {
        // NETWORK 14: 25e6b17a932ef0ac9ee3d4931c7fa43f6a90758493f8939617d28dbfe043a070 [verified].
        let id = tdh_network_id();
        assert_eq!(hex(&id), "25e6b17a932ef0ac9ee3d4931c7fa43f6a90758493f8939617d28dbfe043a070");
        assert_eq!(id[..4], MAINNET_TOPIC_TAG);
    }

    #[test]
    fn chain_tag_from_anchor() {
        // spec/data/anchor.hex (public): "6529ANCH" u16 1 | w0 activation id | w1 height-0 block root | ...
        let a = unhex(
            "36353239414e434800014b67ba7b8c3e69715ecdded5488ec27e5e24088a114e736a7419734cf9b4d326\
             e2be0f04b8694c86199fef202edfa7169845b8f77dee7fc1f638de837214787349a82c6f01d96042935a\
             9ee94cedbc2933dfb3fa68b6111b5f8a66e556af004d468351c87cc136aed2e2122d0675fb06e25cac71\
             93e8c4eced666137a8bd3529",
        )
        .unwrap();
        assert_eq!(a.len(), 138);
        let w0: B32 = a[10..42].try_into().unwrap();
        let w1: B32 = a[42..74].try_into().unwrap();
        // The activation id itself is K(T(tag) || NETWORK_ID || w1) [verified in NETWORK 13.1].
        assert_eq!(k(&[&t("6529.ChainActivation.v1"), &NETWORK_ID, &w1]), w0);
        assert_eq!(chain_tag(&NETWORK_ID, &w1), MAINNET_CHAIN_TAG);
    }

    #[test]
    fn agent_rules() {
        assert!(check_agent(FOLLOWER_AGENT));
        assert!(check_agent("6529-validator/0.27.1"));
        assert!(!check_agent("6529-validator/"));
        assert!(!check_agent("other/1"));
        assert!(!check_agent("6529-validator/0.0.1-follower-and-more-text"));
    }

    #[test]
    fn message_id_shape() {
        let n = NetworkTags::MAINNET;
        let topic = n.chain_topic(ChainTopic::Block);
        let id = message_id(&topic, b"abc");
        assert_eq!(id.len(), 20);
        assert_eq!(id[..], k(&[topic.as_bytes(), b"abc"])[..20]);
        // Topic participates in the id: same data on another topic differs.
        assert_ne!(id, message_id(&n.chain_topic(ChainTopic::Tx), b"abc"));
    }
}
