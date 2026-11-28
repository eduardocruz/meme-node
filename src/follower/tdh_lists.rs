//! `chain-tdh-lists` (TDH-LISTS.md 1; NETWORK-SYNC 1-2). Not needed to follow headers; needed only to
//! execute a TDH daily item. Layouts are [BIN] and the entry hashes were [verified] against real roots
//! in TDH-LISTS, but NO stream body was ever captured, so the vectors below are synthetic.
//!
//! Request: 41 bytes `u32 BE day | u8 kind 1..=4 | root[32] | u32 BE chunk_index` in a `u32` frame.
//! Response (cap 0x5763 = 22371): `u16 BE count | entries | u8 proof_len | proof_len x 32 bytes`,
//! or the single byte `00` (NotServed).
use super::frame::{decode_frame, encode_frame};
use anyhow::{bail, ensure, Result};

pub const REQUEST_LEN: usize = 41;
pub const RESPONSE_MAX: usize = 0x5763;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListKind {
    /// wallet leaves, entry 69 B, chunk 256 (root: wallet_root)
    Wallets = 1,
    /// changes, entry 20 B, chunk 256
    Changes = 2,
    /// pairs, entry 40 B, chunk 256
    Pairs = 3,
    /// actors, variable entry, chunk 32
    Actors = 4,
}

impl ListKind {
    pub fn from_u8(k: u8) -> Result<Self> {
        Ok(match k {
            1 => Self::Wallets,
            2 => Self::Changes,
            3 => Self::Pairs,
            4 => Self::Actors,
            _ => bail!("list kind {k} outside 1..=4"),
        })
    }
    /// Chunk size `1 << (5 + 3 * (kind != 4))` [BIN].
    pub fn chunk(self) -> usize {
        if self == Self::Actors { 32 } else { 256 }
    }
    pub fn fixed_entry(self) -> Option<usize> {
        match self {
            Self::Wallets => Some(69),
            Self::Changes => Some(20),
            Self::Pairs => Some(40),
            Self::Actors => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListsRequest {
    pub day: u32,
    pub kind: ListKind,
    pub root: [u8; 32],
    pub chunk: u32,
}

impl ListsRequest {
    pub fn encode_payload(&self) -> [u8; REQUEST_LEN] {
        let mut o = [0u8; REQUEST_LEN];
        o[0..4].copy_from_slice(&self.day.to_be_bytes());
        o[4] = self.kind as u8;
        o[5..37].copy_from_slice(&self.root);
        o[37..41].copy_from_slice(&self.chunk.to_be_bytes());
        o
    }
    pub fn decode_payload(p: &[u8]) -> Result<Self> {
        ensure!(p.len() == REQUEST_LEN, "a chain-tdh-lists request is {} bytes, not {REQUEST_LEN}", p.len());
        Ok(Self {
            day: u32::from_be_bytes(p[0..4].try_into()?),
            kind: ListKind::from_u8(p[4])?,
            root: p[5..37].try_into()?,
            chunk: u32::from_be_bytes(p[37..41].try_into()?),
        })
    }
    pub fn encode_frame(&self) -> Vec<u8> {
        encode_frame(&self.encode_payload(), REQUEST_LEN).expect("41 bytes")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Entry {
    Wallet { wallet: [u8; 20], cid: [u8; 32], identity_final: u64, wallet_final: u64, n_wallets: u8 },
    Change([u8; 20]),
    Pair([u8; 20], [u8; 20]),
    Actor { wallet: [u8; 20], n: u32, k1: u32, addrs1: Vec<[u8; 20]>, addrs2: Vec<[u8; 20]> },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ListsResponse {
    NotServed,
    Chunk { entries: Vec<Entry>, proof: Vec<[u8; 32]> },
}

fn a20(b: &[u8]) -> [u8; 20] {
    b.try_into().unwrap()
}

/// Decode a response frame for a request of `kind`. Proof verification against the root is NOT done
/// here (see `TDH-LISTS.md` client check); this only parses and enforces the structural limits.
pub fn decode_response(frame: &[u8], kind: ListKind) -> Result<ListsResponse> {
    let p = decode_frame(frame, RESPONSE_MAX)?;
    if p == [0u8] {
        return Ok(ListsResponse::NotServed);
    }
    ensure!(p.len() >= 3, "an answer that isn't a chunk");
    let count = u16::from_be_bytes([p[0], p[1]]) as usize;
    ensure!(count <= kind.chunk(), "a chunk with the wrong entry count");
    let mut at = 2usize;
    let mut entries = Vec::with_capacity(count);
    for _ in 0..count {
        match kind {
            ListKind::Wallets => {
                ensure!(p.len() >= at + 69, "a chunk of the wrong length");
                let e = &p[at..at + 69];
                entries.push(Entry::Wallet {
                    wallet: a20(&e[..20]),
                    cid: e[20..52].try_into()?,
                    identity_final: u64::from_be_bytes(e[52..60].try_into()?),
                    wallet_final: u64::from_be_bytes(e[60..68].try_into()?),
                    n_wallets: e[68],
                });
                at += 69;
            }
            ListKind::Changes => {
                ensure!(p.len() >= at + 20, "a chunk of the wrong length");
                entries.push(Entry::Change(a20(&p[at..at + 20])));
                at += 20;
            }
            ListKind::Pairs => {
                ensure!(p.len() >= at + 40, "a chunk of the wrong length");
                entries.push(Entry::Pair(a20(&p[at..at + 20]), a20(&p[at + 20..at + 40])));
                at += 40;
            }
            ListKind::Actors => {
                ensure!(p.len() >= at + 28, "a chunk of the wrong length");
                let wallet = a20(&p[at..at + 20]);
                let n = u32::from_be_bytes(p[at + 20..at + 24].try_into()?);
                let k1 = u32::from_be_bytes(p[at + 24..at + 28].try_into()?);
                at += 28;
                ensure!(k1 <= 16, "an actor list over 16 addresses");
                ensure!(p.len() >= at + 20 * k1 as usize + 4, "a chunk of the wrong length");
                let addrs1 = p[at..at + 20 * k1 as usize].chunks_exact(20).map(a20).collect();
                at += 20 * k1 as usize;
                let k2 = u32::from_be_bytes(p[at..at + 4].try_into()?);
                at += 4;
                ensure!(k2 <= 16, "an actor list over 16 addresses");
                ensure!(p.len() >= at + 20 * k2 as usize, "a chunk of the wrong length");
                let addrs2 = p[at..at + 20 * k2 as usize].chunks_exact(20).map(a20).collect();
                at += 20 * k2 as usize;
                entries.push(Entry::Actor { wallet, n, k1, addrs1, addrs2 });
            }
        }
    }
    ensure!(p.len() > at, "a chunk of the wrong length");
    let plen = p[at] as usize;
    ensure!(plen <= if kind == ListKind::Actors { 27 } else { 24 }, "a chunk with too many sibling hashes");
    at += 1;
    ensure!(p.len() == at + 32 * plen, "a chunk of the wrong length");
    let proof = p[at..].chunks_exact(32).map(|c| c.try_into().unwrap()).collect();
    Ok(ListsResponse::Chunk { entries, proof })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_is_45_bytes_on_the_wire() {
        // Same 41-byte frame shape as the captured sync/votes and sync/objects requests [verified shape].
        let r = ListsRequest { day: 20784, kind: ListKind::Wallets, root: [0xab; 32], chunk: 43 };
        let f = r.encode_frame();
        assert_eq!(f.len(), 45);
        assert_eq!(&f[..4], &[0, 0, 0, 0x29]);
        assert_eq!(&f[4..8], &20784u32.to_be_bytes());
        assert_eq!(ListsRequest::decode_payload(&f[4..]).unwrap(), r);
        assert!(ListsRequest::decode_payload(&f[4..44]).is_err());
        let mut bad = f[4..].to_vec();
        bad[4] = 5;
        assert!(ListsRequest::decode_payload(&bad).is_err());
    }

    #[test]
    fn not_served_is_one_byte() {
        let f = encode_frame(&[0], RESPONSE_MAX).unwrap();
        assert_eq!(decode_response(&f, ListKind::Changes).unwrap(), ListsResponse::NotServed);
    }

    #[test]
    fn synthetic_chunks() {
        // changes: count 2, two 20-byte entries, proof_len 1.
        let mut p = vec![0, 2];
        p.extend_from_slice(&[1; 20]);
        p.extend_from_slice(&[2; 20]);
        p.push(1);
        p.extend_from_slice(&[9; 32]);
        let r = decode_response(&encode_frame(&p, RESPONSE_MAX).unwrap(), ListKind::Changes).unwrap();
        assert_eq!(
            r,
            ListsResponse::Chunk { entries: vec![Entry::Change([1; 20]), Entry::Change([2; 20])], proof: vec![[9; 32]] }
        );
        // wallets: 69-byte entry.
        let mut w = vec![0, 1];
        w.extend_from_slice(&[3; 20]);
        w.extend_from_slice(&[4; 32]);
        w.extend_from_slice(&7u64.to_be_bytes());
        w.extend_from_slice(&8u64.to_be_bytes());
        w.push(2);
        w.push(0);
        match decode_response(&encode_frame(&w, RESPONSE_MAX).unwrap(), ListKind::Wallets).unwrap() {
            ListsResponse::Chunk { entries, proof } => {
                assert!(proof.is_empty());
                assert_eq!(
                    entries[0],
                    Entry::Wallet { wallet: [3; 20], cid: [4; 32], identity_final: 7, wallet_final: 8, n_wallets: 2 }
                );
            }
            _ => panic!(),
        }
        // actor with k1 = 1, k2 = 0
        let mut a = vec![0, 1];
        a.extend_from_slice(&[5; 20]);
        a.extend_from_slice(&3u32.to_be_bytes());
        a.extend_from_slice(&1u32.to_be_bytes());
        a.extend_from_slice(&[6; 20]);
        a.extend_from_slice(&0u32.to_be_bytes());
        a.push(0);
        assert!(decode_response(&encode_frame(&a, RESPONSE_MAX).unwrap(), ListKind::Actors).is_ok());
    }

    #[test]
    fn rejects_structure_errors() {
        // trailing byte, too many siblings, k1 over 16, count over chunk.
        let mut p = vec![0, 0, 0, 0xff];
        assert!(decode_response(&encode_frame(&p, RESPONSE_MAX).unwrap(), ListKind::Changes).is_err());
        p = vec![0, 0, 25];
        p.extend_from_slice(&[0; 25 * 32]);
        assert!(decode_response(&encode_frame(&p, RESPONSE_MAX).unwrap(), ListKind::Changes).is_err());
        let mut a = vec![0, 1];
        a.extend_from_slice(&[5; 20]);
        a.extend_from_slice(&0u32.to_be_bytes());
        a.extend_from_slice(&17u32.to_be_bytes());
        assert!(decode_response(&encode_frame(&a, RESPONSE_MAX).unwrap(), ListKind::Actors).is_err());
        assert!(decode_response(&encode_frame(&[1, 0, 0], RESPONSE_MAX).unwrap(), ListKind::Actors).is_err());
    }

    #[test]
    fn caps_are_consistent() {
        // 22371 is the worst actor chunk: 32 x 672 + 2 + 1 + 27 x 32 [verified arithmetic in TDH-LISTS].
        assert_eq!(32 * 672 + 2 + 1 + 27 * 32, RESPONSE_MAX);
        assert_eq!(ListKind::Actors.chunk(), 32);
        assert_eq!(ListKind::Wallets.fixed_entry(), Some(69));
    }
}
