//! Casper-FFG style justification and finalization (FINALITY.md, [BIN]; thresholds [INF] pending data).

/// Rule parameters (rule v1 defaults; v5 values unread): finalityNum/Den, floorNum/Den.
#[derive(Clone, Copy, Debug)]
pub struct Params {
    pub fin_num: u128,
    pub fin_den: u128,
    pub floor_num: u128,
    pub floor_den: u128,
}
impl Default for Params {
    fn default() -> Self {
        Params { fin_num: 2, fin_den: 3, floor_num: 1, floor_den: 2 }
    }
}

/// Tally for one epoch: x, y, z as read from the roster summary (meaning [INF]); `present` = tally exists.
#[derive(Clone, Copy, Debug)]
pub struct Tally {
    pub present: bool,
    pub x: u128,
    pub y: u128,
    pub z: u128,
}

/// justified <=> present and a * M < b * d * W (strict), M = max(d*X, c*saturating_sub(Y, Z)).
pub fn justified(p: &Params, t: &Tally, w: u128) -> bool {
    let m = (p.floor_den * t.x).max(p.floor_num * t.y.saturating_sub(t.z));
    t.present && p.fin_num * m < p.fin_den * p.floor_den * w
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Checkpoint {
    pub epoch: u64,
    pub root: [u8; 32],
}

#[derive(Clone, Copy, Debug)]
pub struct Finality {
    pub prev_justified: Checkpoint,
    pub cur_justified: Checkpoint,
    pub finalized: Checkpoint,
    /// bit0 = current, bit1 = previous, shifted left each epoch, masked with 0xe after the shift.
    pub bits: u8,
}

/// Which of the four finalization rules fired, and the new finalized checkpoint, for epoch `e`.
/// `bits` must already include this epoch's shift and justification updates.
pub fn finalize(old: &Finality, bits: u8, e: u64) -> (Vec<u8>, Checkpoint) {
    let (pj, cj) = (old.prev_justified, old.cur_justified);
    let b = |i: u8| bits & (1 << i) != 0;
    let mut fired = Vec::new();
    let mut fin = old.finalized;
    if b(1) && b(2) && b(3) && pj.epoch + 3 == e {
        fired.push(1);
        fin = pj;
    }
    if b(1) && b(2) && pj.epoch + 2 == e {
        fired.push(2);
        fin = pj;
    }
    if b(0) && b(1) && b(2) && cj.epoch + 2 == e {
        fired.push(3);
        fin = cj;
    }
    if b(0) && b(1) && cj.epoch + 1 == e {
        fired.push(4);
        fin = cj;
    }
    (fired, fin)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn threshold_is_strict() {
        let p = Params::default();
        // M = max(2*X, 1*(Y-Z)); a*M < b*d*W  ->  2*M < 6*W.
        let t = Tally { present: true, x: 9, y: 0, z: 0 }; // M = 18 -> 36 < 6W <=> W > 6
        assert!(!justified(&p, &t, 6));
        assert!(justified(&p, &t, 7));
        assert!(!justified(&p, &Tally { present: false, ..t }, 100));
    }
    #[test]
    fn rule_four_finalizes_current_justified() {
        let cp = |e| Checkpoint { epoch: e, root: [e as u8; 32] };
        let f = Finality { prev_justified: cp(8), cur_justified: cp(9), finalized: cp(7), bits: 0 };
        let (fired, fin) = finalize(&f, 0b0011, 10);
        assert_eq!((fired, fin), (vec![4], cp(9)));
    }
}
