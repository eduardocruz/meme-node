//! `/6529/validator/1/sync/*` request bodies (NETWORK-SYNC 3, NETWORK-SYNC-ANSWERS 2-3).
//!
//! All bodies start `u16 tag | u16 version = 1` and travel in a `SyncCodec` frame (cap 1 MiB request,
//! 4 MiB answer). These are the legacy TDH-cycle protocols; a block follower does not need them
//! (docs/FOLLOWER.md). They are kept so the wire map is complete and testable.
//!
//! Tag to protocol: the two docs disagree on `sync/proofs` vs `sync/history`. Resolved here in favour
//! of NETWORK-SYNC-ANSWERS (history = 0x5318 with `root | count | from_leaf | max_leaves`, because the
//! history answer 0x5319 echoes `root` and `from_leaf`, and `max_leaves <= 0x2000` times a
//! 512-byte entry equals the 4 MiB answer cap) [INF, strong]. The tag-to-protocol-string link itself
//! is [INF] (no selector found).
use super::frame::{decode_frame, encode_frame};
use anyhow::{bail, ensure, Result};

pub const REQUEST_FRAME_MAX: usize = 0x10_0000;
pub const ANSWER_FRAME_MAX: usize = 0x40_0000;

pub const TAG_VOTES: u16 = 0x5310;
pub const TAG_OBJECTS: u16 = 0x5314;
pub const TAG_PROOFS: u16 = 0x5316;
pub const TAG_HISTORY: u16 = 0x5318;
pub const TAG_REFUSED: u16 = 0x531f;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncRequest {
    /// `u32 cycle | present u8 | 32 bytes after_key_id` [verified shape, cycle 0x510a = 20746 in a capture; the spec text says 21770, which is a decimal slip].
    Votes { cycle: u32, after_key_id: Option<[u8; 32]> },
    /// `u8 sub 1..=6 | u32 n | 32 bytes hash`; sub 2 carries a hash and n = 0, sub 6 nothing [verified: sub 6].
    Objects { sub: u8, n: u32, hash: [u8; 32] },
    /// `u32 from | u32 to`, `to >= from`, `to - from < 64` [BIN].
    Proofs { from: u32, to: u32 },
    /// `root[32] | u64 count | u64 from_leaf | u32 max_leaves`, `max_leaves 1..=0x2000`, `from_leaf < count` [BIN].
    History { root: [u8; 32], count: u64, from_leaf: u64, max_leaves: u32 },
}

fn head(tag: u16) -> Vec<u8> {
    let mut o = tag.to_be_bytes().to_vec();
    o.extend_from_slice(&1u16.to_be_bytes());
    o
}

impl SyncRequest {
    pub fn encode_payload(&self) -> Result<Vec<u8>> {
        Ok(match self {
            Self::Votes { cycle, after_key_id } => {
                let mut o = head(TAG_VOTES);
                o.extend_from_slice(&cycle.to_be_bytes());
                match after_key_id {
                    Some(k) => {
                        ensure!(*k != [0u8; 32], "present with an all-zero key is an encode error");
                        o.push(1);
                        o.extend_from_slice(k);
                    }
                    None => o.extend_from_slice(&[0u8; 33]),
                }
                o
            }
            Self::Objects { sub, n, hash } => {
                ensure!((1..=6).contains(sub), "objects sub-kind {sub} outside 1..=6");
                let mut o = head(TAG_OBJECTS);
                o.push(*sub);
                o.extend_from_slice(&n.to_be_bytes());
                o.extend_from_slice(hash);
                o
            }
            Self::Proofs { from, to } => {
                ensure!(to >= from && to - from < 64, "proofs range must satisfy to >= from, to - from < 64");
                let mut o = head(TAG_PROOFS);
                o.extend_from_slice(&from.to_be_bytes());
                o.extend_from_slice(&to.to_be_bytes());
                o
            }
            Self::History { root, count, from_leaf, max_leaves } => {
                ensure!((1..=0x2000).contains(max_leaves), "max_leaves outside 1..=0x2000");
                ensure!(from_leaf < count, "from_leaf must be below count");
                let mut o = head(TAG_HISTORY);
                o.extend_from_slice(root);
                o.extend_from_slice(&count.to_be_bytes());
                o.extend_from_slice(&from_leaf.to_be_bytes());
                o.extend_from_slice(&max_leaves.to_be_bytes());
                o
            }
        })
    }

    pub fn decode_payload(p: &[u8]) -> Result<Self> {
        ensure!(p.len() >= 4, "short sync request");
        let tag = u16::from_be_bytes([p[0], p[1]]);
        ensure!(p[2..4] == [0, 1], "sync request version must be 1");
        let b = &p[4..];
        match tag {
            TAG_VOTES => {
                ensure!(b.len() == 37, "votes request body is 37 bytes");
                let after = match b[4] {
                    0 => {
                        ensure!(b[5..] == [0u8; 32], "absent key must be zeros");
                        None
                    }
                    1 => Some(b[5..37].try_into()?),
                    x => bail!("bad present byte {x}"),
                };
                Ok(Self::Votes { cycle: u32::from_be_bytes(b[..4].try_into()?), after_key_id: after })
            }
            TAG_OBJECTS => {
                ensure!(b.len() == 37, "objects request body is 37 bytes");
                ensure!((1..=6).contains(&b[0]), "objects sub-kind {} outside 1..=6", b[0]);
                Ok(Self::Objects { sub: b[0], n: u32::from_be_bytes(b[1..5].try_into()?), hash: b[5..37].try_into()? })
            }
            TAG_PROOFS => {
                ensure!(b.len() == 8, "proofs request body is 8 bytes");
                let (from, to) = (u32::from_be_bytes(b[..4].try_into()?), u32::from_be_bytes(b[4..8].try_into()?));
                ensure!(to >= from && to - from < 64, "proofs range invalid");
                Ok(Self::Proofs { from, to })
            }
            TAG_HISTORY => {
                ensure!(b.len() == 52, "history request body is 52 bytes");
                let max_leaves = u32::from_be_bytes(b[48..52].try_into()?);
                let (count, from_leaf) = (u64::from_be_bytes(b[32..40].try_into()?), u64::from_be_bytes(b[40..48].try_into()?));
                ensure!((1..=0x2000).contains(&max_leaves) && from_leaf < count, "history request invalid");
                Ok(Self::History { root: b[..32].try_into()?, count, from_leaf, max_leaves })
            }
            t => bail!("unknown sync request tag 0x{t:04x}"),
        }
    }

    pub fn encode_frame(&self) -> Result<Vec<u8>> {
        encode_frame(&self.encode_payload()?, REQUEST_FRAME_MAX)
    }
}

/// Refused answer 0x531f: `u8 reason` in 1..=3 (1 Busy, 2 NotHeld, 3 Invalid), accepted for any request [BIN].
pub fn decode_refused(frame: &[u8]) -> Result<u8> {
    let p = decode_frame(frame, ANSWER_FRAME_MAX)?;
    ensure!(p.len() == 5 && p[..4] == [0x53, 0x1f, 0, 1], "not a refused answer");
    ensure!((1..=3).contains(&p[4]), "refused reason {} outside 1..=3", p[4]);
    Ok(p[4])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::unhex;

    #[test]
    fn captured_votes_request() {
        // [verified] probe capture: 00000029 53100001 0000510a + 33 zero bytes (cycle 0x510a = 20746, after absent; spec text "21770" is wrong).
        let wire = unhex("00000029531000010000510a000000000000000000000000000000000000000000000000000000000000000000").unwrap();
        let r = SyncRequest::Votes { cycle: 20746, after_key_id: None };
        assert_eq!(r.encode_frame().unwrap(), wire);
        assert_eq!(SyncRequest::decode_payload(&wire[4..]).unwrap(), r);
    }

    #[test]
    fn captured_objects_request() {
        // [verified] probe capture: 00000029 53140001 06 00000000 + 32 zero bytes (sub 6).
        let wire = unhex("000000295314000106000000000000000000000000000000000000000000000000000000000000000000000000").unwrap();
        let r = SyncRequest::Objects { sub: 6, n: 0, hash: [0; 32] };
        assert_eq!(r.encode_frame().unwrap(), wire);
        assert_eq!(SyncRequest::decode_payload(&wire[4..]).unwrap(), r);
    }

    #[test]
    fn proofs_and_history_sizes() {
        let p = SyncRequest::Proofs { from: 10, to: 73 };
        assert_eq!(p.encode_payload().unwrap().len(), 12); // [BIN] NETWORK-SYNC 3: wire size 12
        assert!(SyncRequest::Proofs { from: 10, to: 74 }.encode_payload().is_err());
        assert!(SyncRequest::Proofs { from: 10, to: 9 }.encode_payload().is_err());
        let h = SyncRequest::History { root: [5; 32], count: 100, from_leaf: 99, max_leaves: 0x2000 };
        let e = h.encode_payload().unwrap();
        assert_eq!(e.len(), 56); // [BIN] 4 + 32 + 8 + 8 + 4
        assert_eq!(SyncRequest::decode_payload(&e).unwrap(), h);
        assert!(SyncRequest::History { root: [5; 32], count: 100, from_leaf: 100, max_leaves: 1 }.encode_payload().is_err());
        assert!(SyncRequest::History { root: [5; 32], count: 100, from_leaf: 0, max_leaves: 0x2001 }.encode_payload().is_err());
    }

    #[test]
    fn votes_after_key_and_errors() {
        let r = SyncRequest::Votes { cycle: 1, after_key_id: Some([9; 32]) };
        assert_eq!(SyncRequest::decode_payload(&r.encode_payload().unwrap()).unwrap(), r);
        assert!(SyncRequest::Votes { cycle: 1, after_key_id: Some([0; 32]) }.encode_payload().is_err());
        assert!(SyncRequest::decode_payload(&[0x53, 0x10, 0, 2]).is_err());
        assert!(SyncRequest::decode_payload(&[0x99, 0x99, 0, 1]).is_err());
    }

    #[test]
    fn refused() {
        let f = encode_frame(&[0x53, 0x1f, 0, 1, 2], ANSWER_FRAME_MAX).unwrap();
        assert_eq!(f.len(), 9);
        assert_eq!(decode_refused(&f).unwrap(), 2);
        assert!(decode_refused(&encode_frame(&[0x53, 0x1f, 0, 1, 4], ANSWER_FRAME_MAX).unwrap()).is_err());
    }
}
