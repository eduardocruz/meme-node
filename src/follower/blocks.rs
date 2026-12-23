//! `chain-blocks` request/response and the `chain-block` gossip message (NETWORK-CHAIN-PAYLOADS 2, 4).
//!
//! BlocksRequest (`chain_node::wire`, 0x102fd6e70 / 0x102fd7100) [BIN, no capture exists]:
//! ```text
//! by range : 01 | u64 start_height | u16 count        count 1..=64      (11 bytes)
//! by root  : 02 | u32 n | n x 32-byte block root      n 1..=64          (5 + 32n bytes)
//! ```
//! inside the `u32 len` SyncCodec frame; request frame cap 0x1000, response frame cap 0x100104.
//! Response: list framing `u32 count | count x (u32 len | Block)`, count <= 64, each item <= 0x4000,
//! total <= 1 MiB [BIN for the caps; the server-side encoding is [INF] by symmetry, never captured].
//!
//! Block (also the `chain-block` gossip payload) [verified on 17 captured messages]:
//! `41 03 00 01 | 41 01 00 01 | signed header | 41 02 | body`, ends exactly at header + `body_len`
//! (`body_len` counts the 2-byte `41 02` tag).
use super::frame::{decode_frame, decode_list, encode_frame, encode_list, ListCaps};
use crate::{body, hash::*, header};
use anyhow::{bail, ensure, Result};

pub const REQUEST_FRAME_MAX: usize = 0x1000;
pub const RESPONSE_FRAME_MAX: usize = 0x100104;
pub const MAX_BLOCKS: usize = 64;
pub const MAX_BLOCK_BYTES: usize = 0x4000;
pub const MAX_TOTAL_BYTES: usize = 0x10_0000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BlocksRequest {
    ByRange { start: u64, count: u16 },
    ByRoot(Vec<B32>),
}

impl BlocksRequest {
    pub fn encode_payload(&self) -> Result<Vec<u8>> {
        match self {
            Self::ByRange { start, count } => {
                ensure!((1..=MAX_BLOCKS as u16).contains(count), "count {count} outside 1..=64");
                let mut o = vec![1u8];
                o.extend_from_slice(&start.to_be_bytes());
                o.extend_from_slice(&count.to_be_bytes());
                Ok(o)
            }
            Self::ByRoot(roots) => {
                ensure!((1..=MAX_BLOCKS).contains(&roots.len()), "{} roots outside 1..=64", roots.len());
                let mut o = vec![2u8];
                o.extend_from_slice(&(roots.len() as u32).to_be_bytes());
                for r in roots {
                    o.extend_from_slice(r);
                }
                Ok(o)
            }
        }
    }

    pub fn decode_payload(p: &[u8]) -> Result<Self> {
        ensure!(!p.is_empty(), "empty blocks request");
        match p[0] {
            1 => {
                ensure!(p.len() == 11, "by-range request is 11 bytes, not {}", p.len());
                let count = u16::from_be_bytes([p[9], p[10]]);
                ensure!((1..=MAX_BLOCKS as u16).contains(&count), "count {count} outside 1..=64");
                Ok(Self::ByRange { start: u64::from_be_bytes(p[1..9].try_into()?), count })
            }
            2 => {
                ensure!(p.len() >= 5, "short by-root request");
                let n = u32::from_be_bytes(p[1..5].try_into()?) as usize;
                ensure!((1..=MAX_BLOCKS).contains(&n), "{n} roots outside 1..=64");
                ensure!(p.len() == 5 + 32 * n, "by-root request length {} != {}", p.len(), 5 + 32 * n);
                Ok(Self::ByRoot(p[5..].chunks_exact(32).map(|c| c.try_into().unwrap()).collect()))
            }
            k => bail!("unknown blocks request kind {k}"),
        }
    }

    /// Full wire form: `u32 len | payload`.
    pub fn encode_frame(&self) -> Result<Vec<u8>> {
        encode_frame(&self.encode_payload()?, REQUEST_FRAME_MAX)
    }
    pub fn decode_frame(buf: &[u8]) -> Result<Self> {
        Self::decode_payload(decode_frame(buf, REQUEST_FRAME_MAX)?)
    }
}

const LIST_CAPS: ListCaps =
    ListCaps { min_count: 0, max_count: MAX_BLOCKS, max_item: MAX_BLOCK_BYTES, max_total: MAX_TOTAL_BYTES };

/// A (possibly shorter than asked, possibly empty [INF]) list of raw block messages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlocksResponse(pub Vec<Vec<u8>>);

impl BlocksResponse {
    pub fn encode_frame(&self) -> Result<Vec<u8>> {
        encode_frame(&encode_list(&self.0), RESPONSE_FRAME_MAX)
    }
    pub fn decode_frame(buf: &[u8]) -> Result<Self> {
        Ok(Self(decode_list(decode_frame(buf, RESPONSE_FRAME_MAX)?, LIST_CAPS)?))
    }
    /// Decode every item and check that the blocks link (each parent = previous root).
    pub fn parse_linked(&self) -> Result<Vec<BlockMessage>> {
        let mut out: Vec<BlockMessage> = Vec::new();
        for raw in &self.0 {
            let m = BlockMessage::parse(raw)?;
            if let Some(prev) = out.last() {
                ensure!(m.header.parent == prev.root, "blocks do not link at height {}", m.header.height);
            }
            out.push(m);
        }
        Ok(out)
    }
}

/// A decoded block message. Signatures are NOT checked here (BLS verification lives in `crate::bls`).
#[derive(Debug, Clone)]
pub struct BlockMessage {
    pub header: header::Header,
    pub root: B32,
    pub body: Vec<u8>,
}

pub const BLOCK_RECORD: [u8; 4] = [0x41, 0x03, 0x00, 0x01];
pub const HEADER_RECORD: [u8; 4] = [0x41, 0x01, 0x00, 0x01];
pub const BODY_TAG: [u8; 2] = [0x41, 0x02];

impl BlockMessage {
    pub fn parse(raw: &[u8]) -> Result<Self> {
        ensure!(raw.len() >= 8 && raw[..4] == BLOCK_RECORD, "not a block record (41030001)");
        ensure!(raw[4..8] == HEADER_RECORD, "not a signed header record (41010001)");
        let h = header::parse_header(&raw[8..])?;
        let at = 8 + h.size;
        ensure!(raw.len() >= at + 2 && raw[at..at + 2] == BODY_TAG, "missing body tag 4102");
        ensure!(h.body_len as usize >= 2, "body_len {} < 2", h.body_len);
        let end = at + h.body_len as usize;
        ensure!(raw.len() == end, "message is {} bytes, header says {end}", raw.len());
        let root = header::block_root(&h);
        Ok(Self { header: h, root, body: raw[at + 2..].to_vec() })
    }

    /// Recompute the body root from the body bytes and compare with the header.
    pub fn body_root_matches(&self) -> Result<bool> {
        let b = body::parse_body(&self.body)?;
        ensure!(b.trailing.is_empty(), "{} trailing body bytes", b.trailing.len());
        Ok(body::body_root(&b.sections)? == self.header.body_root)
    }

    /// Is this body good enough to store or to take from a peer: its root matches, or the block is of a rule whose body layout this build does not
    /// know (`light::compat::KNOWN_BODY_RULE`), where a body that cannot be checked is kept like any other (the header, signed by the block maker, is what binds the block).
    pub fn body_acceptable(&self) -> bool {
        self.body_root_matches().unwrap_or(false) || crate::light::compat::layout_unknown_for(self.header.rule)
    }

    /// A block from a chain-export record (`bodies-all/*.txt.gz`: header bytes and body bytes): `(message, raw bytes as the network carries them)`.
    /// [verified on the 5,000 blocks 0..=4999 of `bodies-0-4999.txt.gz`] The export's `body` is `body_len` bytes read from just after the `4102` tag, so it
    /// is the real body followed by the first 2 bytes beyond the message (the genesis record: `0001000000003ed8` = the 6-byte body `000100000000` + `3ed8`).
    /// The header's `body_len` counts the tag and the body, so the real body is the export body without its last 2 bytes. A body that is already
    /// `body_len - 2` bytes (a clean extract) is taken as it is. Any other length is an error.
    pub fn from_export(header_bytes: &[u8], body: &[u8]) -> Result<(Self, Vec<u8>)> {
        let h = header::parse_header(header_bytes)?;
        ensure!(h.size == header_bytes.len(), "export header is {} bytes, parsed {}", header_bytes.len(), h.size);
        let want = (h.body_len as usize).checked_sub(2).ok_or_else(|| anyhow::anyhow!("block {}: body_len {} < 2", h.height, h.body_len))?;
        let real = if body.len() == want + 2 {
            &body[..want]
        } else if body.len() == want {
            body
        } else {
            bail!("block {}: the header says the body is {want} bytes, the export holds {}", h.height, body.len());
        };
        Ok((Self { root: header::block_root(&h), header: h, body: real.to_vec() }, Self::encode(header_bytes, real)))
    }

    pub fn encode(header_bytes: &[u8], body: &[u8]) -> Vec<u8> {
        let mut o = BLOCK_RECORD.to_vec();
        o.extend_from_slice(&HEADER_RECORD);
        o.extend_from_slice(header_bytes);
        o.extend_from_slice(&BODY_TAG);
        o.extend_from_slice(body);
        o
    }
}

/// `chain-block` gossip precheck: size only (`p2p::chain::precheck`, kind 0) [BIN].
pub fn precheck_block(len: usize) -> bool {
    len <= MAX_BLOCK_BYTES
}

#[cfg(test)]
mod tests {
    use super::*;

    /// First mainnet block of `testdata/blocks-dump.txt` rebuilt into its gossip form.
    fn sample_blocks() -> Vec<Vec<u8>> {
        let txt = std::fs::read_to_string("testdata/blocks-dump.txt").unwrap();
        txt.lines()
            .map(|l| {
                let j: serde_json::Value = serde_json::from_str(l).unwrap();
                let hdr = unhex(j["header"].as_str().unwrap()).unwrap();
                let body_len = j["body_len"].as_u64().unwrap() as usize;
                let body = unhex(j["body"].as_str().unwrap()).unwrap();
                // The dump keeps 2 bytes of the next record after the body; body_len counts the tag.
                BlockMessage::encode(&hdr, &body[..body_len - 2])
            })
            .collect()
    }

    #[test]
    fn request_vectors() {
        let r = BlocksRequest::ByRange { start: 35176, count: 64 };
        let f = r.encode_frame().unwrap();
        assert_eq!(f, unhex("0000000b0100000000000089680040").unwrap());
        assert_eq!(BlocksRequest::decode_frame(&f).unwrap(), r);

        let by_root = BlocksRequest::ByRoot(vec![[7; 32], [9; 32]]);
        let f = by_root.encode_frame().unwrap();
        assert_eq!(f.len(), 4 + 5 + 64);
        assert_eq!(&f[4..9], &[2, 0, 0, 0, 2]);
        assert_eq!(BlocksRequest::decode_frame(&f).unwrap(), by_root);
    }

    #[test]
    fn request_limits() {
        assert!(BlocksRequest::ByRange { start: 0, count: 0 }.encode_payload().is_err());
        assert!(BlocksRequest::ByRange { start: 0, count: 65 }.encode_payload().is_err());
        assert!(BlocksRequest::ByRoot(vec![]).encode_payload().is_err());
        assert!(BlocksRequest::ByRoot(vec![[0; 32]; 65]).encode_payload().is_err());
        assert!(BlocksRequest::decode_payload(&[3]).is_err());
        assert!(BlocksRequest::decode_payload(&[1, 0, 0, 0, 0, 0, 0, 0, 1, 0]).is_err()); // 10 bytes
        let mut p = BlocksRequest::ByRoot(vec![[1; 32]]).encode_payload().unwrap();
        p.push(0);
        assert!(BlocksRequest::decode_payload(&p).is_err());
        // The largest legal by-root request fits the request frame cap (2053 <= 4096).
        assert!(BlocksRequest::ByRoot(vec![[1; 32]; 64]).encode_frame().is_ok());
    }

    #[test]
    fn block_message_roundtrip_on_real_blocks() {
        let blocks = sample_blocks();
        assert!(blocks.len() >= 20);
        for raw in &blocks {
            let m = BlockMessage::parse(raw).unwrap();
            assert!(precheck_block(raw.len()));
            assert_eq!(m.header.network, NETWORK_ID);
            // body_len counts the 2-byte 4102 tag [verified], and the body root recomputes.
            assert!(m.body_root_matches().unwrap(), "height {}", m.header.height);
        }
        // Heights 35170..=35190 are consecutive in the dump (one block per slot, no gaps): a linked response.
        let mut run: Vec<(u64, Vec<u8>)> = blocks
            .iter()
            .map(|b| (BlockMessage::parse(b).unwrap().header.height, b.clone()))
            .filter(|(h, _)| (35170..=35190).contains(h))
            .collect();
        run.sort_by_key(|(h, _)| *h);
        let run: Vec<Vec<u8>> = run.into_iter().map(|(_, b)| b).collect();
        assert!(run.len() >= 15);
        let resp = BlocksResponse(run.clone());
        let back = BlocksResponse::decode_frame(&resp.encode_frame().unwrap()).unwrap();
        assert_eq!(back, resp);
        // Slots may skip, so only parent links are required, and a reversed order must never link.
        let linked = back.parse_linked();
        let heights: Vec<u64> = linked.map(|v| v.iter().map(|m| m.header.height).collect()).unwrap();
        assert!(heights.windows(2).all(|w| w[1] == w[0] + 1));
        let mut rev = run;
        rev.reverse();
        assert!(BlocksResponse(rev).parse_linked().is_err());
    }

    #[test]
    fn rejects_malformed_blocks() {
        let raw = sample_blocks().remove(0);
        let mut bad = raw.clone();
        bad[1] = 4;
        assert!(BlockMessage::parse(&bad).is_err());
        assert!(BlockMessage::parse(&raw[..raw.len() - 1]).is_err());
        let mut long = raw.clone();
        long.push(0);
        assert!(BlockMessage::parse(&long).is_err());
        assert!(!precheck_block(MAX_BLOCK_BYTES + 1));
    }

    #[test]
    fn response_caps() {
        let big = vec![vec![0u8; MAX_BLOCK_BYTES + 1]];
        assert!(BlocksResponse::decode_frame(&encode_frame(&encode_list(&big), RESPONSE_FRAME_MAX).unwrap()).is_err());
        let many = vec![vec![0u8; 4]; 65];
        assert!(BlocksResponse::decode_frame(&encode_frame(&encode_list(&many), RESPONSE_FRAME_MAX).unwrap()).is_err());
        // An empty answer (peer holds none of the range [INF]) is a valid list.
        assert_eq!(BlocksResponse::decode_frame(&BlocksResponse(vec![]).encode_frame().unwrap()).unwrap().0.len(), 0);
    }
}
