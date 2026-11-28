//! Committee shuffle and seed (HANDOFF 4.1, [BIN]; `shuffle`/`seed` in spec6529.py).
use crate::hash::*;

/// Fisher-Yates driven by ChainShuffle.v1 hashes: one hash per 4 swaps, u64 big-endian words.
pub fn shuffle(n: usize, seed: &B32) -> Vec<usize> {
    let mut perm: Vec<usize> = (0..n).collect();
    for kk in 0..n.saturating_sub(1) {
        let i = n - 1 - kk;
        let hb = k(&[&t("6529.ChainShuffle.v1"), seed, &u((kk >> 2) as u64)]);
        let w = be(&hb[8 * (kk & 3)..8 * (kk & 3) + 8]) as u64;
        let j = (w % (i as u64 + 1)) as usize;
        perm.swap(i, j);
    }
    perm
}

/// seed = K(T("6529.ChainCommittees.v1") || R || U(epoch) || randao_mix(epoch - 2)).
pub fn seed(r: &B32, epoch: u64, mix_epoch_minus_2: &B32) -> B32 {
    k(&[&t("6529.ChainCommittees.v1"), r, &u(epoch), mix_epoch_minus_2])
}

/// Committees per slot: C = min(max(ceil(N / (cap * slots_per_epoch)), 1), max_per_slot) [BIN, committee-trace 2].
pub fn per_slot(n: usize, cap: usize, max_per_slot: usize, spe: usize) -> usize {
    let d = cap * spe;
    let c = if d == 0 { 1 } else { n.div_ceil(d).max(1) };
    c.min(max_per_slot)
}

/// Committees of one epoch: `out[slot_in_epoch][committee]` = key_ids. The roster is sorted ascending by key_id,
/// its INDICES are shuffled (no weight repetition) and cut into S*C contiguous chunks [BIN, verified on mainnet
/// with C=1: committeeCap and maxCommitteesPerSlot are not known, the data implies C=1].
pub fn construct(roster: &[B32], epoch: u64, mix: &B32, r: &B32) -> Vec<Vec<Vec<B32>>> {
    let mut ids = roster.to_vec();
    ids.sort();
    let n = ids.len();
    let (spe, c) = (8usize, per_slot(n, 4096, 1, 8));
    let perm = shuffle(n, &seed(r, epoch, mix));
    let tot = spe * c;
    (0..spe)
        .map(|s| (0..c).map(|ci| { let g = s * c + ci; perm[n * g / tot..n * (g + 1) / tot].iter().map(|i| ids[*i]).collect() }).collect())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn shuffle_is_a_permutation() {
        let mut p = shuffle(305, &[7; 32]);
        p.sort();
        assert_eq!(p, (0..305).collect::<Vec<_>>());
        assert_ne!(shuffle(10, &[1; 32]), shuffle(10, &[2; 32]));
    }
}
