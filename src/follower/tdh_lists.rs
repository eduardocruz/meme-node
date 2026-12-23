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


// ---- verification (the requester's check, CHAIN-SPEC 3.5 / P61 3.5; official `chain-node/src/engine/daily/chunks.rs::check`) ----

use crate::hash::{k, list_root, merkle_top, t, u, B32};

impl ListKind {
    /// Root class of the list (`6529.TdhWalletRoot.v1`, `6529.TdhChanges.v1`, `6529.TdhPairs.v1`, `6529.TdhActors.v1`) [official source].
    pub fn root_class(self) -> &'static str {
        match self {
            Self::Wallets => "6529.TdhWalletRoot.v1",
            Self::Changes => "6529.TdhChanges.v1",
            Self::Pairs => "6529.TdhPairs.v1",
            Self::Actors => "6529.TdhActors.v1",
        }
    }
    /// log2 of the chunk size (8, or 5 for actors).
    pub fn log2(self) -> u32 {
        if self == Self::Actors { 5 } else { 8 }
    }
}

fn addr_word(a: &[u8; 20]) -> B32 {
    let mut w = [0u8; 32];
    w[12..].copy_from_slice(a);
    w
}

/// CE of a `list<address>`: `u32 BE length`, then the addresses.
fn address_list_ce(a: &[[u8; 20]]) -> Vec<u8> {
    let mut o = (a.len() as u32).to_be_bytes().to_vec();
    a.iter().for_each(|x| o.extend_from_slice(x));
    o
}

impl Entry {
    /// The leaf hash under the list's leaf tag: `keccak256(TAG(leaf) || words)` with address words left-padded to 32 bytes and integers as 32-byte words.
    pub fn leaf_hash(&self) -> B32 {
        match self {
            Entry::Wallet { wallet, cid, identity_final, wallet_final, n_wallets } => {
                k(&[&t("6529.TdhWalletLeaf.v1"), &addr_word(wallet), cid, &u(*identity_final), &u(*wallet_final), &u(*n_wallets)])
            }
            Entry::Change(a) => k(&[&t("6529.TdhChange.v1"), &addr_word(a)]),
            Entry::Pair(lo, hi) => k(&[&t("6529.TdhPair.v1"), &addr_word(lo), &addr_word(hi)]),
            Entry::Actor { wallet, n, addrs1, addrs2, .. } => {
                k(&[&t("6529.TdhActor.v1"), &addr_word(wallet), &u(*n), &k(&[&address_list_ce(addrs1)]), &k(&[&address_list_ce(addrs2)])])
            }
        }
    }
    /// The entry in its wire fields.
    pub fn encode_into(&self, o: &mut Vec<u8>) {
        match self {
            Entry::Wallet { wallet, cid, identity_final, wallet_final, n_wallets } => {
                o.extend_from_slice(wallet);
                o.extend_from_slice(cid);
                o.extend_from_slice(&identity_final.to_be_bytes());
                o.extend_from_slice(&wallet_final.to_be_bytes());
                o.push(*n_wallets);
            }
            Entry::Change(a) => o.extend_from_slice(a),
            Entry::Pair(a, b) => {
                o.extend_from_slice(a);
                o.extend_from_slice(b);
            }
            Entry::Actor { wallet, n, addrs1, addrs2, .. } => {
                o.extend_from_slice(wallet);
                o.extend_from_slice(&n.to_be_bytes());
                o.extend_from_slice(&address_list_ce(addrs1));
                o.extend_from_slice(&address_list_ce(addrs2));
            }
        }
    }
}

/// `ROOT(rootClass, count, top)` of a whole list.
pub fn list_root_of(kind: ListKind, entries: &[Entry]) -> B32 {
    list_root(kind.root_class(), &entries.iter().map(Entry::leaf_hash).collect::<Vec<_>>())
}

/// What a checked answer is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Checked {
    /// The single byte `00`: the peer holds no such list (or the chunk is past its end). Charges nothing; ask later or another peer.
    NotServed,
    /// The chunk's entries, tied to the list's root by the proof.
    Chunk(Vec<Entry>),
}

/// The first entry index and the number of entries of chunk `chunk` in a list of `count`, or None past the end.
pub fn span(kind: ListKind, count: u32, chunk: u32) -> Option<(usize, usize)> {
    let size = kind.chunk() as u64;
    let first = chunk as u64 * size;
    if first >= count as u64 {
        return None;
    }
    Some((first as usize, size.min(count as u64 - first) as usize))
}

/// The requester's check of the answer frame `frame` to `req` for a list of `count` entries (the count in the day's TdhDailyApply item): the entry count must be the chunk's size (or what is
/// left for the last chunk), the proof must have exactly the siblings the walk uses, and `ROOT(rootClass, count, top)` must equal `req.root`. Any failure is an error (a bad chunk).
pub fn check_chunk(req: &ListsRequest, count: u32, frame: &[u8]) -> Result<Checked> {
    let ListsResponse::Chunk { entries, proof } = decode_response(frame, req.kind)? else { return Ok(Checked::NotServed) };
    let (_, want) = span(req.kind, count, req.chunk).ok_or_else(|| anyhow::anyhow!("a chunk past the end of the list was asked for"))?;
    ensure!(entries.len() == want, "a chunk of {} entries, expected {want}", entries.len());
    let mut h = merkle_top(&entries.iter().map(Entry::leaf_hash).collect::<Vec<_>>());
    let (mut i, mut last, mut used) = (req.chunk as u64, (count as u64 - 1) >> req.kind.log2(), 0usize);
    let node = t("6529.MerkleNode.v1");
    while last > 0 {
        if i % 2 == 1 {
            h = k(&[&node, proof.get(used).ok_or_else(|| anyhow::anyhow!("a chunk with a sibling missing"))?, &h]);
            used += 1;
        } else if i < last {
            h = k(&[&node, &h, proof.get(used).ok_or_else(|| anyhow::anyhow!("a chunk with a sibling missing"))?]);
            used += 1;
        }
        i >>= 1;
        last >>= 1;
    }
    ensure!(used == proof.len(), "a chunk with siblings left over");
    ensure!(k(&[&t(req.kind.root_class()), &u(count), &h]) == req.root, "the chunk does not hash to the list's root");
    Ok(Checked::Chunk(entries))
}

/// The serving side, as the official node keeps a list (`Served`): used by the synthetic peer of the tests only (the Watcher never serves).
pub struct ServedList {
    kind: ListKind,
    entries: Vec<Entry>,
    levels: Vec<Vec<B32>>,
    pub root: B32,
}

impl ServedList {
    pub fn new(kind: ListKind, entries: Vec<Entry>) -> Self {
        let hashes: Vec<B32> = entries.iter().map(Entry::leaf_hash).collect();
        let mut levels = vec![hashes.chunks(kind.chunk()).map(merkle_top).collect::<Vec<_>>()];
        let node = t("6529.MerkleNode.v1");
        while let Some(l) = levels.last().filter(|l| l.len() > 1) {
            let up = l.chunks(2).map(|p| if p.len() == 2 { k(&[&node, &p[0], &p[1]]) } else { p[0] }).collect();
            levels.push(up);
        }
        let root = list_root_of(kind, &entries);
        Self { kind, entries, levels, root }
    }
    pub fn count(&self) -> u32 {
        self.entries.len() as u32
    }
    /// The answer payload (not framed) to the chunk `chunk`: entries and siblings, or the single byte `00` past the end.
    pub fn answer_payload(&self, chunk: u32) -> Vec<u8> {
        let Some((first, n)) = span(self.kind, self.count(), chunk) else { return vec![0] };
        let node_levels = &self.levels[..self.levels.len() - 1];
        let (mut i, mut sib) = (chunk as usize, vec![]);
        for l in node_levels {
            if i % 2 == 1 {
                sib.push(l[i - 1]);
            } else if i + 1 < l.len() {
                sib.push(l[i + 1]);
            }
            i /= 2;
        }
        let mut o = (n as u16).to_be_bytes().to_vec();
        for e in &self.entries[first..first + n] {
            e.encode_into(&mut o);
        }
        o.push(sib.len() as u8);
        sib.iter().for_each(|s| o.extend_from_slice(s));
        o
    }
    /// The answer to a request frame payload (41 bytes), framed; `00` when the root or day is not this list's.
    pub fn answer_frame(&self, req: &ListsRequest) -> Vec<u8> {
        let p = if req.root == self.root && req.kind == self.kind { self.answer_payload(req.chunk) } else { vec![0] };
        encode_frame(&p, RESPONSE_MAX).expect("within the cap")
    }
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

    fn wallet(i: u32) -> Entry {
        let mut w = [0u8; 20];
        w[16..].copy_from_slice(&i.to_be_bytes());
        Entry::Wallet { wallet: w, cid: [(i % 251) as u8; 32], identity_final: 1000 + i as u64, wallet_final: 500 + i as u64, n_wallets: 1 + (i % 3) as u8 }
    }

    fn entries_of(kind: ListKind, n: u32) -> Vec<Entry> {
        (0..n)
            .map(|i| {
                let a = |x: u32| {
                    let mut w = [0u8; 20];
                    w[16..].copy_from_slice(&x.to_be_bytes());
                    w
                };
                match kind {
                    ListKind::Wallets => wallet(i),
                    ListKind::Changes => Entry::Change(a(i)),
                    ListKind::Pairs => Entry::Pair(a(i), a(i + 7)),
                    ListKind::Actors => Entry::Actor { wallet: a(i), n: i + 2, k1: 2, addrs1: vec![a(1), a(2)], addrs2: (0..(i % 4)).map(a).collect() },
                }
            })
            .collect()
    }

    fn fix_actor_k(es: Vec<Entry>) -> Vec<Entry> {
        // the wire form of an actor carries k1 = the length of its first list; make the in-memory entry equal to what decode gives
        es.into_iter()
            .map(|e| match e {
                Entry::Actor { wallet, n, addrs1, addrs2, .. } => Entry::Actor { wallet, n, k1: addrs1.len() as u32, addrs1, addrs2 },
                x => x,
            })
            .collect()
    }

    #[test]
    fn every_chunk_of_every_kind_round_trips_and_verifies() {
        for kind in [ListKind::Wallets, ListKind::Changes, ListKind::Pairs, ListKind::Actors] {
            for n in [1u32, 2, 31, 32, 33, 255, 256, 257, 700] {
                let es = fix_actor_k(entries_of(kind, n));
                let list = ServedList::new(kind, es.clone());
                assert_eq!(list.root, list_root_of(kind, &es));
                let chunks = (n as usize).div_ceil(kind.chunk()) as u32;
                let mut got = vec![];
                for c in 0..chunks {
                    let req = ListsRequest { day: 20788, kind, root: list.root, chunk: c };
                    assert_eq!(ListsRequest::decode_payload(&req.encode_payload()).unwrap(), req);
                    match check_chunk(&req, n, &list.answer_frame(&req)).unwrap_or_else(|e| panic!("{kind:?} n={n} chunk {c}: {e:#}")) {
                        Checked::Chunk(e) => got.extend(e),
                        Checked::NotServed => panic!("served list answered 00"),
                    }
                }
                assert_eq!(got, es, "{kind:?} n={n}");
                assert_eq!(list_root_of(kind, &got), list.root, "reassembled root");
                // past the end is 00
                let past = ListsRequest { day: 20788, kind, root: list.root, chunk: chunks };
                assert_eq!(list.answer_payload(chunks), vec![0]);
                assert!(check_chunk(&past, n, &list.answer_frame(&past)).is_ok_and(|c| c == Checked::NotServed));
            }
        }
    }

    #[test]
    fn a_wrong_root_count_entry_or_sibling_is_rejected() {
        let kind = ListKind::Wallets;
        let list = ServedList::new(kind, entries_of(kind, 700));
        let req = ListsRequest { day: 1, kind, root: list.root, chunk: 1 };
        let frame = list.answer_frame(&req);
        assert!(check_chunk(&req, 700, &frame).is_ok());
        // another root
        let mut bad = req.clone();
        bad.root[0] ^= 1;
        assert!(check_chunk(&bad, 700, &frame).is_err());
        // a count that is not the item's
        assert!(check_chunk(&req, 699, &frame).is_err());
        assert!(check_chunk(&req, 1_000, &frame).is_err());
        // a flipped byte in an entry (identity_final of the first wallet), then in a sibling
        for at in [4 + 2 + 55, frame.len() - 5] {
            let mut f = frame.clone();
            f[at] ^= 0x01;
            assert!(check_chunk(&req, 700, &f).is_err(), "byte {at}");
        }
        // a sibling dropped / added
        let mut p = frame[4..].to_vec();
        let plen_at = 2 + 256 * 69;
        assert_eq!(p[plen_at], 2);
        p[plen_at] = 1;
        p.truncate(p.len() - 32);
        assert!(check_chunk(&req, 700, &encode_frame(&p, RESPONSE_MAX).unwrap()).is_err());
        // a chunk of the wrong size (entries dropped)
        let other = ServedList::new(kind, entries_of(kind, 600));
        let r2 = ListsRequest { day: 1, kind, root: other.root, chunk: 0 };
        assert!(check_chunk(&r2, 600, &other.answer_frame(&r2)).is_ok());
        assert!(check_chunk(&r2, 100, &other.answer_frame(&r2)).is_err());
        // a request past the end for the count
        let r3 = ListsRequest { chunk: 3, ..req.clone() };
        assert!(check_chunk(&r3, 700, &frame).is_err());
    }

    #[test]
    fn the_leaf_hashes_follow_the_official_layout() {
        // wallet leaf = keccak256(TAG("6529.TdhWalletLeaf.v1") || address word || cid || u(identity) || u(wallet) || u(count)), 6 words
        let e = wallet(5);
        let Entry::Wallet { wallet, cid, identity_final, wallet_final, n_wallets } = e.clone() else { unreachable!() };
        let mut buf = t("6529.TdhWalletLeaf.v1").to_vec();
        buf.extend([0u8; 12]);
        buf.extend(wallet);
        buf.extend(cid);
        buf.extend(u(identity_final));
        buf.extend(u(wallet_final));
        buf.extend(u(n_wallets));
        assert_eq!(e.leaf_hash(), k(&[&buf]));
        // the empty list has the zero top
        assert_eq!(list_root_of(ListKind::Changes, &[]), k(&[&t("6529.TdhChanges.v1"), &u(0u64), &[0u8; 32]]));
    }

    /// A REAL list: the validator's own day-20788 wallet list (bundled, `data/`), whose wallet_root equals the on-chain TdhDailyApply item's (11,195 wallets). Recomputing the root from the leaves with
    /// this module's leaf hash and list root reproduces it, and chunking + proofs from the same leaves verify: the leaf layout, tags and the tree are the chain's.
    #[test]
    fn the_real_day_20788_wallet_list_hashes_to_the_chain_root() {
        use std::io::Read;
        let gz = include_bytes!("../../data/tdh-wallet-leaves-own-20788.json.gz");
        let mut text = String::new();
        flate2::read::GzDecoder::new(&gz[..]).read_to_string(&mut text).unwrap();
        let v: serde_json::Value = serde_json::from_str(&text).unwrap();
        let entries: Vec<Entry> = v["leaves"]
            .as_array()
            .unwrap()
            .iter()
            .map(|l| {
                let b = hex::decode(l.as_str().unwrap().trim_start_matches("0x")).unwrap();
                Entry::Wallet {
                    wallet: b[..20].try_into().unwrap(),
                    cid: b[20..52].try_into().unwrap(),
                    identity_final: u64::from_be_bytes(b[52..60].try_into().unwrap()),
                    wallet_final: u64::from_be_bytes(b[60..68].try_into().unwrap()),
                    n_wallets: b[68],
                }
            })
            .collect();
        assert_eq!(entries.len(), 11_195);
        let root = list_root_of(ListKind::Wallets, &entries);
        assert_eq!(hex::encode(root), v["wallet_root"].as_str().unwrap().trim_start_matches("0x"));
        // and the whole chunked path over the real leaves
        let list = ServedList::new(ListKind::Wallets, entries.clone());
        let mut got = vec![];
        for c in 0..(11_195u32).div_ceil(256) {
            let req = ListsRequest { day: 20788, kind: ListKind::Wallets, root, chunk: c };
            let Checked::Chunk(e) = check_chunk(&req, 11_195, &list.answer_frame(&req)).unwrap() else { panic!() };
            got.extend(e);
        }
        assert_eq!(got, entries);
    }
}
