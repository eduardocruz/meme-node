//! Ed25519 point and signature-scalar checks as the 6529 validator 0.27.1 performs them (spec `tools/ed25519_check.py`, [BIN]).
//!
//! * `enrollable(pk)` = `chain_tx::sig::is_enrollable_ed25519_key` 0x10333c770 (op 0x301 with granteeKeyType 2, detail field 4):
//!   dalek `CompressedEdwardsY::decompress`, re-compress and compare bytes with the input (a non-canonical y >= p, or a sign bit on
//!   x = 0, is refused), then `!is_small_order` (order 1, 2, 4 or 8 refused; a mixed-order point is accepted).
//! * `s_canonical(sig)` = `Scalar::from_canonical_bytes` on `sig[32..64]`: s < L.
//!
//! Affine arithmetic over big integers; only used for admission checks, never in a hot path.
use num_bigint::BigUint;
use std::sync::OnceLock;

struct Consts {
    p: BigUint,
    d: BigUint,
    i: BigUint,
    l: BigUint,
}
fn c() -> &'static Consts {
    static C: OnceLock<Consts> = OnceLock::new();
    C.get_or_init(|| {
        let p = (BigUint::from(1u8) << 255) - BigUint::from(19u8);
        let inv = |x: &BigUint| x.modpow(&(&p - 2u8), &p);
        // d = -121665 / 121666
        let d = (&p - BigUint::from(121665u32) % &p) * inv(&BigUint::from(121666u32)) % &p;
        let i = BigUint::from(2u8).modpow(&((&p - 1u8) / 4u8), &p);
        let l = (BigUint::from(1u8) << 252) + BigUint::parse_bytes(b"27742317777372353535851937790883648493", 10).unwrap();
        Consts { p, d, i, l }
    })
}
type Pt = (BigUint, BigUint);

fn inv(x: &BigUint) -> BigUint {
    let p = &c().p;
    x.modpow(&(p - 2u8), p)
}
fn decompress(b: &[u8; 32]) -> Option<Pt> {
    let k = c();
    let n = BigUint::from_bytes_le(b);
    let sign = (&n >> 255u32) & BigUint::from(1u8);
    let y = (&n & ((BigUint::from(1u8) << 255) - 1u8)) % &k.p;
    let one = BigUint::from(1u8);
    let yy = &y * &y % &k.p;
    let u = (&yy + &k.p - &one) % &k.p;
    let v = (&k.d * &yy + &one) % &k.p;
    let x2: BigUint = u * inv(&v) % &k.p;
    let mut x = x2.modpow(&((&k.p + 3u8) / 8u8), &k.p);
    if (&x * &x) % &k.p != x2 {
        x = x * &k.i % &k.p;
    }
    if (&x * &x) % &k.p != x2 {
        return None;
    }
    if (&x & &one) != sign {
        x = (&k.p - &x) % &k.p;
    }
    Some((x, y))
}
fn compress(pt: &Pt) -> [u8; 32] {
    let (x, y) = pt;
    let n = y | ((x & BigUint::from(1u8)) << 255u32);
    let mut out = [0u8; 32];
    let b = n.to_bytes_le();
    out[..b.len()].copy_from_slice(&b);
    out
}
fn add(a: &Pt, b: &Pt) -> Pt {
    let k = c();
    let t = &k.d * &a.0 % &k.p * &b.0 % &k.p * &a.1 % &k.p * &b.1 % &k.p;
    let one = BigUint::from(1u8);
    let x = (&a.0 * &b.1 + &b.0 * &a.1) % &k.p * inv(&((&one + &t) % &k.p)) % &k.p;
    let y = (&a.1 * &b.1 + &a.0 * &b.0) % &k.p * inv(&((&one + &k.p - &t) % &k.p)) % &k.p;
    (x, y)
}
fn small_order(pt: &Pt) -> bool {
    let mut q = pt.clone();
    for _ in 0..3 {
        q = add(&q, &q);
    }
    q.0 == BigUint::from(0u8) && q.1 == BigUint::from(1u8)
}

/// `is_enrollable_ed25519_key`: decompresses, re-compresses to the same 32 bytes, and is not of small order.
pub fn enrollable(pk: &[u8]) -> bool {
    let Ok(b) = <[u8; 32]>::try_from(pk) else { return false };
    match decompress(&b) {
        Some(pt) => compress(&pt) == b && !small_order(&pt),
        None => false,
    }
}
/// `Scalar::from_canonical_bytes` on the S half of a 64-byte signature: S < L.
pub fn s_canonical(sig: &[u8]) -> bool {
    sig.len() == 64 && BigUint::from_bytes_le(&sig[32..]) < c().l
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn selftest() {
        let mut base = vec![0x58u8];
        base.extend_from_slice(&[0x66; 31]);
        assert!(enrollable(&base));
        let mut id = vec![1u8];
        id.extend_from_slice(&[0; 31]);
        assert!(!enrollable(&id));
        let mut ny = vec![0xee];
        ny.extend_from_slice(&[0xff; 30]);
        ny.push(0x7f);
        assert!(!enrollable(&ny));
    }
}
