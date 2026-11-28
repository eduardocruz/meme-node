//! Hashing primitives: keccak256, tag hashes, 32-byte words, Merkle lists (spec HANDOFF section 3).
use tiny_keccak::{Hasher, Keccak};

pub type B32 = [u8; 32];

/// keccak256 over the concatenation of `parts`.
pub fn k(parts: &[&[u8]]) -> B32 {
    let mut h = Keccak::v256();
    for p in parts {
        h.update(p);
    }
    let mut out = [0u8; 32];
    h.finalize(&mut out);
    out
}

/// `T(tag)` = keccak256 of the ASCII tag.
pub fn t(tag: &str) -> B32 {
    k(&[tag.as_bytes()])
}

/// `U(n)`: 32-byte big-endian word.
pub fn u(n: impl Into<u128>) -> B32 {
    let mut w = [0u8; 32];
    w[16..].copy_from_slice(&n.into().to_be_bytes());
    w
}

/// Big-endian integer of up to 16 bytes.
pub fn be(b: &[u8]) -> u128 {
    b.iter().fold(0u128, |a, x| (a << 8) | *x as u128)
}

pub fn hex0x(b: &[u8]) -> String {
    format!("0x{}", hex::encode(b))
}

pub fn unhex(s: &str) -> anyhow::Result<Vec<u8>> {
    Ok(hex::decode(s.strip_prefix("0x").unwrap_or(s))?)
}

pub fn unhex32(s: &str) -> anyhow::Result<B32> {
    unhex(s)?.try_into().map_err(|_| anyhow::anyhow!("expected 32 bytes: {s}"))
}

pub const NETWORK_ID: B32 = hex_literal(*b"f2da16732d8b1807cf341522824d9942be9c3d21def66ac1ee79610191c7dedf");
pub const GENESIS: B32 = hex_literal(*b"e97d178382e428ca19ee6db38cd96002a1f7d1d1addb1b04210f7fcfb91b1392");
pub const EMPTY_RESULTS_ROOT: B32 = hex_literal(*b"6b5f6d9a7b75b4f9986d11a6aa62750369d67156a69f9747984f2c32903b0f87");

const fn nib(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        _ => panic!("bad hex"),
    }
}
const fn hex_literal(s: [u8; 64]) -> B32 {
    let mut out = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        out[i] = nib(s[2 * i]) << 4 | nib(s[2 * i + 1]);
        i += 1;
    }
    out
}

pub fn merkle_top(leaves: &[B32]) -> B32 {
    if leaves.is_empty() {
        return [0; 32];
    }
    let node = t("6529.MerkleNode.v1");
    let mut ls = leaves.to_vec();
    while ls.len() > 1 {
        let mut next: Vec<B32> = ls.chunks(2).filter(|c| c.len() == 2).map(|c| k(&[&node, &c[0], &c[1]])).collect();
        if ls.len() % 2 == 1 {
            next.push(*ls.last().unwrap()); // odd last node moves up unchanged
        }
        ls = next;
    }
    ls[0]
}

pub fn list_root(tag: &str, leaves: &[B32]) -> B32 {
    k(&[&t(tag), &u(leaves.len() as u64), &merkle_top(leaves)])
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn keccak_empty() {
        assert_eq!(hex::encode(k(&[])), "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470");
    }
    #[test]
    fn network_id_derivation() {
        // NETWORK_ID = K(T("6529.Network.v1") || K("6529-chain-1") || genesis)
        assert_eq!(k(&[&t("6529.Network.v1"), &k(&[b"6529-chain-1"]), &GENESIS]), NETWORK_ID);
    }
}
