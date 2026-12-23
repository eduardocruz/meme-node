//! The pool clearing step of rule 19: which swaps are taken and what they get (spec BLOCK-END-RULE19 section 3.7).
//!
//! Pure arithmetic over a pool's reserves and its held swaps; reading and writing the families (0x1801 Pool, 0x1803 Swap, balances, 0x1804/0x1805 lists)
//! is not done here. The spec states the order, the four passes and the output formula; the "side's greatest-ratio taker" test and the invariant check are
//! taken from the public validator's `handlers/pool.rs` (cross-check, 0.31.18), whose own unit test (`no_fifth_pass`) is used as a test vector below.
//! **Not verified against chain data** (no block of rule 19 exists in our data).
use crate::hash::{B32, k, t};
use ruint::aliases::{U256, U512};
use std::collections::BTreeSet;

/// Basis points: the fee is `g = 10,000 - fee_bps`.
pub const BPS: u128 = 10_000;
pub const DRAW_TAG: &str = "6529.SwapDraw.v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    A,
    B,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Swap {
    pub trader: B32,
    pub side: Side,
    pub amount_in: u128,
    pub min_out: u128,
}

/// One pool: reserves (x, y) = balances less held swaps, and g = 10,000 - fee_bps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Book {
    pub x: u128,
    pub y: u128,
    pub g: u128,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PoolError {
    /// An output past 2^128.
    Overflow,
    /// A broken invariant or a reserve overdrawn: the node stops (0xF001).
    Invariant(&'static str),
}

/// `floor(a x b / c)` in 512 bits; `None` when `c` is 0 or the result does not fit 128 bits.
fn mul_div(a: u128, b: u128, c: u128) -> Option<u128> {
    mul_div_wide(U512::from(a) * U512::from(b), U512::from(c))
}
fn mul_div_wide(num: U512, den: U512) -> Option<u128> {
    if den == U512::ZERO {
        return None;
    }
    let q = num / den;
    if q > U512::from(u128::MAX) { None } else { Some(q.to::<u128>()) }
}

impl Book {
    pub fn new(x: u128, y: u128, fee_bps: u16) -> Self {
        Book { x, y, g: BPS - fee_bps as u128 }
    }
    /// A swap of `amount_in` on `side` at taken sums (a, b): side A `floor(amountIn g (10,000 y + g b) / ((10,000 x + g a) 10,000))`, side B symmetric.
    pub fn out(&self, side: Side, amount_in: u128, a: u128, b: u128) -> Result<u128, PoolError> {
        let big_x = U512::from(BPS) * U512::from(self.x) + U512::from(self.g) * U512::from(a);
        let big_y = U512::from(BPS) * U512::from(self.y) + U512::from(self.g) * U512::from(b);
        let (num, den) = if side == Side::A { (big_y, big_x) } else { (big_x, big_y) };
        mul_div_wide(U512::from(amount_in) * U512::from(self.g) * num, den * U512::from(BPS)).ok_or(PoolError::Overflow)
    }
    pub fn passes(&self, sw: &Swap, a: u128, b: u128) -> Result<bool, PoolError> {
        Ok(self.out(sw.side, sw.amount_in, a, b)? >= sw.min_out)
    }
}

/// `H("6529.SwapDraw.v1", mix, poolId, trader)`; `mix` is the block's RANDAO mix **after** its reveal.
pub fn draw(mix: &B32, pool_id: &B32, trader: &B32) -> B32 {
    k(&[&t(DRAW_TAG), mix, pool_id, trader])
}

fn wide(a: u128, b: u128) -> U256 {
    U256::from(a) * U256::from(b)
}

/// A side's order: `minOut / amountIn` lowest first (cross-multiplied in 256 bits), then the lower `amountIn`, then the lower draw (32-byte big-endian).
pub fn order_side(side: &mut [Swap], mix: &B32, pool_id: &B32) {
    side.sort_by(|u, v| {
        wide(u.min_out, v.amount_in)
            .cmp(&wide(v.min_out, u.amount_in))
            .then(u.amount_in.cmp(&v.amount_in))
            .then_with(|| draw(mix, pool_id, &u.trader).cmp(&draw(mix, pool_id, &v.trader)))
    });
}

/// The taken traders and the sums (a, b) of taken inputs per side. Four passes over the two ordered sides: A, B, A, B. A swap joins the taken set when it still
/// passes at the new sums and so does the side's taken swap of the greatest ratio (the latest in the order) when that one lies after it.
pub fn choose(book: &Book, swaps: &[Swap], mix: &B32, pool_id: &B32) -> Result<(BTreeSet<B32>, u128, u128), PoolError> {
    let mut sides: [Vec<Swap>; 2] = [vec![], vec![]];
    for s in swaps {
        sides[(s.side == Side::B) as usize].push(s.clone());
    }
    for s in &mut sides {
        order_side(s, mix, pool_id);
    }
    let mut taken = BTreeSet::new();
    let (mut a, mut b) = (0u128, 0u128);
    let mut top: [Option<usize>; 2] = [None, None];
    for kside in [0usize, 1, 0, 1] {
        for i in 0..sides[kside].len() {
            let sw = &sides[kside][i];
            if taken.contains(&sw.trader) {
                continue;
            }
            let (na, nb) = if kside == 0 { (a + sw.amount_in, b) } else { (a, b + sw.amount_in) };
            if !book.passes(sw, na, nb)? {
                continue;
            }
            if let Some(hi) = top[kside].filter(|hi| *hi > i) {
                if !book.passes(&sides[kside][hi], na, nb)? {
                    continue;
                }
            }
            taken.insert(sw.trader);
            (a, b) = (na, nb);
            top[kside] = Some(top[kside].map_or(i, |hi| hi.max(i)));
        }
    }
    Ok((taken, a, b))
}

/// The result of clearing one pool.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cleared {
    /// (trader, output) for taken swaps in input order; `None` = the swap gets its input back (RETURNED).
    pub outs: Vec<(B32, Option<u128>)>,
    pub a: u128,
    pub b: u128,
    /// The new reserves x', y'.
    pub x2: u128,
    pub y2: u128,
}

/// Clear one pool: choose, price the taken swaps at (a, b), and check x' y' >= x y (else the node stops, 0xF001) before any write.
/// Output of a side A swap is paid in asset B (reduces y), and the reverse.
pub fn clear_pool(book: &Book, swaps: &[Swap], mix: &B32, pool_id: &B32) -> Result<Cleared, PoolError> {
    let (taken, a, b) = choose(book, swaps, mix, pool_id)?;
    let (mut out_a, mut out_b) = (0u128, 0u128);
    let mut outs = vec![];
    for sw in swaps {
        if taken.contains(&sw.trader) {
            let o = book.out(sw.side, sw.amount_in, a, b)?;
            if sw.side == Side::A { out_b += o } else { out_a += o }
            outs.push((sw.trader, Some(o)));
        } else {
            outs.push((sw.trader, None));
        }
    }
    let x2 = (book.x + a).checked_sub(out_a).ok_or(PoolError::Invariant("a clearing step past its reserve"))?;
    let y2 = (book.y + b).checked_sub(out_b).ok_or(PoolError::Invariant("a clearing step past its reserve"))?;
    // x' y' >= x y  <=>  floor(x' y' / y) >= x
    if mul_div(x2, y2, book.y).is_some_and(|q| q < book.x) {
        return Err(PoolError::Invariant("a clearing step lowered x y (0xF001)"));
    }
    Ok(Cleared { outs, a, b, x2, y2 })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sw(i: u8, side: Side, amount_in: u128, min_out: u128) -> Swap {
        Swap { trader: [i; 32], side, amount_in, min_out }
    }

    #[test]
    fn single_swap_output_formula() {
        let book = Book::new(1_000, 1_000, 30);
        assert_eq!(book.g, 9_970);
        // floor(100 x 9970 x 10,000 x 1000 / ((10,000 x 1000 + 9970 x 100) x 10,000)) = 90
        assert_eq!(book.out(Side::A, 100, 100, 0).unwrap(), 90);
        // symmetric for B
        assert_eq!(book.out(Side::B, 100, 0, 100).unwrap(), 90);
        // a swap against the other side's input gets more: more of B is flowing in
        assert!(book.out(Side::A, 100, 100, 50).unwrap() > 90);
    }

    #[test]
    fn ratio_order_then_amount_then_draw() {
        let (mix, pid) = ([3u8; 32], [4u8; 32]);
        // ratios minOut/amountIn: 1: 59/110, 2: 263/390, 3: 100/200 = 0.5
        let mut v = vec![sw(1, Side::A, 110, 59), sw(2, Side::A, 390, 263), sw(3, Side::A, 200, 100)];
        order_side(&mut v, &mix, &pid);
        assert_eq!(v.iter().map(|s| s.trader[0]).collect::<Vec<_>>(), vec![3, 1, 2]);
        // equal ratio: the lower amountIn first
        let mut v = vec![sw(1, Side::A, 200, 100), sw(2, Side::A, 100, 50)];
        order_side(&mut v, &mix, &pid);
        assert_eq!(v[0].trader[0], 2);
        // equal ratio and amount: the lower draw first, and the draw reads the mix
        let mut v = vec![sw(1, Side::A, 100, 50), sw(2, Side::A, 100, 50)];
        order_side(&mut v, &mix, &pid);
        let (d1, d2) = (draw(&mix, &pid, &[1; 32]), draw(&mix, &pid, &[2; 32]));
        assert_eq!(v[0].trader[0], if d1 < d2 { 1 } else { 2 });
        let d1b = draw(&[9; 32], &pid, &[1; 32]);
        assert_ne!(d1, d1b);
    }

    /// Vector from the public validator's own test `no_fifth_pass` (pool.rs `two_round_controls`, 0.31.18): x = y = 1000, fee 30 bps, seven swaps; the fourth
    /// would pass on an extra A pass and must be returned. Expected taken [1, 2, 3, 5], sums (500, 1210), new reserves (682, 1477).
    #[test]
    fn four_passes_no_fifth() {
        let book = Book::new(1_000, 1_000, 30);
        let orders = [
            (Side::A, 110, 59),
            (Side::A, 390, 263),
            (Side::B, 570, 305),
            (Side::A, 770, 620),
            (Side::B, 640, 56),
            (Side::B, 360, 433),
            (Side::B, 380, 472),
        ];
        let swaps: Vec<Swap> = orders.iter().enumerate().map(|(i, (s, a, m))| sw(i as u8 + 1, *s, *a, *m)).collect();
        let (mix, pid) = ([3u8; 32], [4u8; 32]);
        for rev in [false, true] {
            let mut input = swaps.clone();
            if rev {
                input.reverse(); // the choice does not depend on the input order
            }
            let (taken, a, b) = choose(&book, &input, &mix, &pid).unwrap();
            assert_eq!(taken, [1u8, 2, 3, 5].iter().map(|i| [*i; 32]).collect::<BTreeSet<_>>());
            assert_eq!((a, b), (500, 1_210));
            let c = clear_pool(&book, &input, &mix, &pid).unwrap();
            assert_eq!((c.x2, c.y2), (682, 1_477));
            assert!(c.x2 * c.y2 >= 1_000 * 1_000);
            for (t, o) in &c.outs {
                let s = input.iter().find(|s| &s.trader == t).unwrap();
                match o {
                    Some(o) => assert!(*o >= s.min_out),
                    None => assert!(![1u8, 2, 3, 5].contains(&t[0])),
                }
            }
        }
    }

    #[test]
    fn nothing_taken_when_no_swap_passes() {
        let book = Book::new(1_000, 1_000, 30);
        let c = clear_pool(&book, &[sw(1, Side::A, 100, 1_000)], &[0; 32], &[0; 32]).unwrap();
        assert_eq!(c.outs, vec![([1; 32], None)]);
        assert_eq!((c.a, c.b, c.x2, c.y2), (0, 0, 1_000, 1_000));
    }

    #[test]
    fn the_invariant_never_goes_down_for_a_taken_swap() {
        let book = Book::new(1_000_000, 2_000_000, 30);
        let swaps = [sw(1, Side::A, 5_000, 1), sw(2, Side::B, 9_000, 1), sw(3, Side::A, 123, 1)];
        let c = clear_pool(&book, &swaps, &[7; 32], &[8; 32]).unwrap();
        assert!(U256::from(c.x2) * U256::from(c.y2) >= U256::from(book.x) * U256::from(book.y));
    }
}
