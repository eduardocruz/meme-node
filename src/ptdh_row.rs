//! The pTDH row's records (P65, rule 10 on) as the block-end steps read and write them, re-expressed from the official executor (6529-validator v0.31.18, Apache-2.0; no official file is copied):
//! `typed/ptdh.rs` (the `PtdhGrant` 0811 and `PtdhHolder` 0816 layouts), `ptdh/own.rs` (`live_grant`, `give_back`, `scan_cut`), `ptdh/credit.rs` (`credit`, `room_reads`) and
//! `ratings/scan.rs` (`ProxyPrices`, `proxy_cost`). Used by the rating scan's reductions (`day_roll::reduce_one`), the vote scan's credit (`day_roll::vote_voter_plan`) and the merge's routes unit.
//!
//! No state we hold has a pTDH record (no loan has opened on the chain), so none of this is matched against a real block: it is covered by unit tests that port the official ones and by the synthetic
//! differential in `tools/official-harness` (`docs/OFFICIAL-ANSWER-KEY.md`, "synthetic").
use crate::day_roll::RollGap;
use crate::exec::rec::{Rd, W};
use crate::hash::B32;
use crate::predict_sys::{key, Ov};

fn gap<T>(name: &'static str, need: impl Into<String>) -> Result<T, RollGap> {
    Err(RollGap { name, need: need.into() })
}

/// `PtdhHolder` kinds (`ptdh_ops::grantee`) and the decision key kinds (`ptdh_ops::key`).
pub const PRINCIPAL: u8 = 1;
pub const ADDRESS: u8 = 2;
pub const KEY_WAVE: u8 = 6;
pub const KEY_DECISION: u8 = 7;
/// A grant's `status` (`ptdh::status`).
pub const PENDING: u8 = 1;
pub const ACTIVE: u8 = 2;
/// Rating matters (`ratings::lists`): REP, NIC and a wave's REP.
pub const REP: u8 = 1;
pub const NIC: u8 = 2;
pub const WAVE_REP: u8 = 3;

/// What a reduced rating adds to its unit under the pTDH row (`ProxyPrices::of`): the `PtdhGrant` read and decode every `viaGrant` pays (3,700 + 400), and, for a live grant, the holder's read and the
/// decode and write compute of both records (3,700 + 2,100 - 400). 40,500 + 4,100 + 5,400 = 50,000 (the official test `flows.rs`).
pub const VIA_READ: u64 = 4_100;
pub const PROXIED: u64 = 5_400;

/// `PtdhHolder[(holderKind, holder)]` (0816), 130 bytes with the 4-byte header.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Holder {
    pub out_u: u64,
    pub out_a: u64,
    pub held_u: u64,
    pub held_a: u64,
    pub out_rep: u64,
    pub out_nic: u64,
    pub out_wave_rep: u64,
    pub used_rep: u64,
    pub used_nic: u64,
    pub used_wave_rep: u64,
    pub dec_peak: u64,
    pub in_u: u64,
    pub in_a: u64,
    pub grants_out: u32,
    pub narrow_keys: u32,
    pub in_keys: u32,
    pub receiving_mask: u16,
    pub grantor_at: u32,
    pub checked_day: u32,
}
impl Holder {
    pub const LEN: usize = 130;
    pub fn dec(v: &[u8]) -> Option<Holder> {
        let mut r = Rd::val(v)?;
        let h = Holder {
            out_u: r.u64()?, out_a: r.u64()?, held_u: r.u64()?, held_a: r.u64()?, out_rep: r.u64()?, out_nic: r.u64()?, out_wave_rep: r.u64()?, used_rep: r.u64()?, used_nic: r.u64()?,
            used_wave_rep: r.u64()?, dec_peak: r.u64()?, in_u: r.u64()?, in_a: r.u64()?, grants_out: r.u32()?, narrow_keys: r.u32()?, in_keys: r.u32()?, receiving_mask: r.u16()?, grantor_at: r.u32()?,
            checked_day: r.u32()?,
        };
        (r.left() == 0).then_some(h)
    }
    pub fn enc(&self) -> Vec<u8> {
        W::rec(0x0816).u64(self.out_u).u64(self.out_a).u64(self.held_u).u64(self.held_a).u64(self.out_rep).u64(self.out_nic).u64(self.out_wave_rep).u64(self.used_rep).u64(self.used_nic)
            .u64(self.used_wave_rep).u64(self.dec_peak).u64(self.in_u).u64(self.in_a).u32(self.grants_out).u32(self.narrow_keys).u32(self.in_keys).u16(self.receiving_mask).u32(self.grantor_at)
            .u32(self.checked_day).done()
    }
    /// Section 3, "Deletion": every field but `checked_day` is 0.
    pub fn is_empty(&self) -> bool {
        Holder { checked_day: 0, ..self.clone() } == Holder::default()
    }
    /// `in_keys` above the UNLIMITED and ALL_DECISIONS terms.
    pub fn holds_in_records(&self) -> bool {
        self.in_keys > u32::from(self.in_u > 0) + u32::from(self.in_a > 0)
    }
    pub fn used(&self, m: u8) -> Option<u64> {
        match m { REP => Some(self.used_rep), NIC => Some(self.used_nic), WAVE_REP => Some(self.used_wave_rep), _ => None }
    }
    fn used_mut(&mut self, m: u8) -> Option<&mut u64> {
        match m { REP => Some(&mut self.used_rep), NIC => Some(&mut self.used_nic), WAVE_REP => Some(&mut self.used_wave_rep), _ => None }
    }
}
pub fn holder_key(kind: u8, id: &B32) -> Vec<u8> {
    key(0x0816, &[&[kind], id])
}
/// `ptdh::put_holder`: a holder with every field but `checkedDay` 0 is deleted.
pub fn put_holder(ov: &mut Ov, kind: u8, id: &B32, h: &Holder) {
    let k = holder_key(kind, id);
    if h.is_empty() { ov.del(k) } else { ov.put(k, h.enc()) }
}

/// `PtdhGrant[grantId]` (0811), 159 bytes with the header.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Grant {
    pub grantor: B32,
    pub grantee_kind: u8,
    pub grantee: B32,
    pub scope_id: B32,
    pub amount: u64,
    pub held: u64,
    pub used_rep: u64,
    pub used_nic: u64,
    pub used_wave_rep: u64,
    pub end_day: u32,
    pub status: u8,
    pub votes_ended: u8,
    pub settle_day: u32,
    pub cut_day: u32,
    pub list_index: u32,
}
impl Grant {
    pub const LEN: usize = 159;
    pub fn dec(v: &[u8]) -> Option<Grant> {
        let mut r = Rd::val(v)?;
        let g = Grant {
            grantor: r.b32()?, grantee_kind: r.u8()?, grantee: r.b32()?, scope_id: r.b32()?, amount: r.u64()?, held: r.u64()?, used_rep: r.u64()?, used_nic: r.u64()?, used_wave_rep: r.u64()?,
            end_day: r.u32()?, status: r.u8()?, votes_ended: r.u8()?, settle_day: r.u32()?, cut_day: r.u32()?, list_index: r.u32()?,
        };
        (r.left() == 0).then_some(g)
    }
    pub fn enc(&self) -> Vec<u8> {
        W::rec(0x0811).raw(&self.grantor).u8(self.grantee_kind).raw(&self.grantee).raw(&self.scope_id).u64(self.amount).u64(self.held).u64(self.used_rep).u64(self.used_nic).u64(self.used_wave_rep)
            .u32(self.end_day).u8(self.status).u8(self.votes_ended).u32(self.settle_day).u32(self.cut_day).u32(self.list_index).done()
    }
    fn used_mut(&mut self, m: u8) -> Option<&mut u64> {
        match m { REP => Some(&mut self.used_rep), NIC => Some(&mut self.used_nic), WAVE_REP => Some(&mut self.used_wave_rep), _ => None }
    }
}
pub fn grant_key(id: &B32) -> Vec<u8> {
    key(0x0811, &[id])
}

/// `own::live_grant`: the grant `via` names, when it exists, is PENDING or ACTIVE and has grantor `g`. A record that does not decode is a named stop.
pub fn live_grant(ov: &Ov, g: &B32, via: &B32) -> Result<Option<Grant>, RollGap> {
    let Some(v) = ov.get(&grant_key(via)) else { return Ok(None) };
    let Some(r) = Grant::dec(&v) else { return gap("ptdh-grant-layout", format!("PtdhGrant (0811) of {} bytes, expected {}", v.len(), Grant::LEN)) };
    Ok((matches!(r.status, PENDING | ACTIVE) && r.grantor == *g).then_some(r))
}

/// The price a reduced rating with this `viaGrant` adds (`ratings::scan::proxy_cost`): nothing without one, the grant's read with one, and the holder's read and the two records' compute when the grant is live.
pub fn proxy_extra(ov: &Ov, g: &B32, via: &B32) -> Result<u64, RollGap> {
    if *via == [0u8; 32] {
        return Ok(0);
    }
    Ok(if live_grant(ov, g, via)?.is_some() { VIA_READ + PROXIED } else { VIA_READ })
}

/// `own::give_back`: lowers matter `m`'s `used` in grant `grant` and in its grantor `g`'s summary by `back` (a zero `back` writes nothing). Going below 0 is an invariant of the official code (a stop here).
fn give_back(ov: &mut Ov, g: &B32, m: u8, grant: &B32, back: u64) -> Result<(), RollGap> {
    if back == 0 {
        return Ok(());
    }
    let gk = grant_key(grant);
    let Some(gr) = ov.get(&gk) else { return gap("ptdh-live-grant-absent", "a live grant is absent") };
    let Some(mut r) = Grant::dec(&gr) else { return gap("ptdh-grant-layout", "PtdhGrant does not decode") };
    let Some(u) = r.used_mut(m) else { return gap("ptdh-matter", format!("a rating of matter {m}, which pTDH does not know")) };
    let Some(n) = u.checked_sub(back) else { return gap("ptdh-used-below-0", "a proxied rating's size above its grant's used") };
    *u = n;
    ov.put(gk, r.enc());
    let hk = holder_key(PRINCIPAL, g);
    let Some(hv) = ov.get(&hk) else { return gap("ptdh-holder-absent", "a grantor with a live grant has no PtdhHolder") };
    let Some(mut h) = Holder::dec(&hv) else { return gap("ptdh-holder-layout", format!("PtdhHolder (0816) of {} bytes, expected {}", hv.len(), Holder::LEN)) };
    let Some(u) = h.used_mut(m) else { return gap("ptdh-matter", format!("a rating of matter {m}")) };
    let Some(n) = u.checked_sub(back) else { return gap("ptdh-used-below-0", "a proxied rating's size above its grantor's used") };
    *u = n;
    put_holder(ov, PRINCIPAL, g, &h);
    Ok(())
}

/// `own::scan_cut` (the rating scan's `used` rule, P65 section 6): a reduced rating of rater `g`, matter `m`, whose `viaGrant` is a live pTDH grant of `g` lowers that grant's and `g`'s summary's `used` by the cut.
/// Returns whether it did.
pub fn scan_cut(ov: &mut Ov, g: &B32, m: u8, via: &B32, cut: u64) -> Result<bool, RollGap> {
    if *via == [0u8; 32] || live_grant(ov, g, via)?.is_none() {
        return Ok(false);
    }
    give_back(ov, g, m, via, cut)?;
    Ok(true)
}

/// `credit::room_reads`: the most reads steps 1 to 5 of `credit` can make, from the voter's own summary: 1 + 2 [narrowKeys > 0] + 2 [it holds In records] + 3 x popcount(receivingMask); 1 with no summary.
pub fn room_reads(ov: &Ov, p: &B32) -> Result<u64, RollGap> {
    let Some(v) = ov.get(&holder_key(PRINCIPAL, p)) else { return Ok(1) };
    let Some(h) = Holder::dec(&v) else { return gap("ptdh-holder-layout", format!("PtdhHolder (0816) of {} bytes, expected {}", v.len(), Holder::LEN)) };
    Ok(1 + 2 * u64::from(h.narrow_keys > 0) + 2 * u64::from(h.holds_in_records()) + 3 * u64::from(h.receiving_mask.count_ones()))
}

fn in_amount(ov: &Ov, kind: u8, id: &B32, k: u8, kid: &B32) -> Result<u128, RollGap> {
    let Some(v) = ov.get(&key(0x0815, &[&[kind], id, &[k], kid])) else { return Ok(0) };
    let Some(mut r) = Rd::val(&v) else { return gap("ptdh-in-layout", "PtdhIn (0815) does not decode") };
    let Some(a) = r.u64() else { return gap("ptdh-in-layout", "PtdhIn (0815) does not decode") };
    Ok(u128::from(a))
}
fn in_records(ov: &Ov, kind: u8, id: &B32, h: &Holder, wave: &B32, decision: &B32) -> Result<u128, RollGap> {
    let mut sum = 0u128;
    if h.holds_in_records() {
        for (k, kid) in [(KEY_WAVE, wave), (KEY_DECISION, decision)] {
            sum += in_amount(ov, kind, id, k, kid)?;
        }
    }
    Ok(sum)
}

/// `ptdh::credit::credit` for the vote scan (`Free` reads, factor 10,000; P69 is not defined at any rule set we hold, so T is `cap(p)` as it stands): voter `p`'s credit in the decision `decision` of wave
/// `wave`, reading only as far as `need` requires. `t` is the voter's wallet cap, `wallets` its BoundAt list in index order.
pub fn credit(ov: &Ov, p: &B32, wallets: &[[u8; 20]], wave: &B32, decision: &B32, t: u128, need: u128) -> Result<u128, RollGap> {
    // 1. no summary: the plain cap
    let Some(hv) = ov.get(&holder_key(PRINCIPAL, p)) else { return Ok(t) };
    let Some(h) = Holder::dec(&hv) else { return gap("ptdh-holder-layout", format!("PtdhHolder (0816) of {} bytes, expected {}", hv.len(), Holder::LEN)) };
    // 2. held amounts count: they leave the grantor's out only at the settle
    let mut out = u128::from(h.out_u) + u128::from(h.held_u) + u128::from(h.out_a) + u128::from(h.held_a);
    if h.narrow_keys > 0 {
        for (k, kid) in [(KEY_WAVE, wave), (KEY_DECISION, decision)] {
            if let Some(ov_) = ov.get(&key(0x0814, &[p, &[k], kid])) {
                let mut r = Rd::val(&ov_).ok_or(RollGap { name: "ptdh-out-layout", need: "PtdhOut (0814) does not decode".into() })?;
                let (Some(a), Some(he)) = (r.u64(), r.u64()) else { return gap("ptdh-out-layout", "PtdhOut (0814) does not decode") };
                out += u128::from(a) + u128::from(he);
            }
        }
    }
    // 3. the first test: a need within own' is answered with own'
    let mut total = t.saturating_sub(out) + u128::from(h.in_u) + u128::from(h.in_a);
    if need <= total {
        return Ok(total);
    }
    // 4.
    total += in_records(ov, PRINCIPAL, p, &h, wave, decision)?;
    // 5. a plain wallet's grants count for the identity it is bound to
    for i in 0..16usize {
        if h.receiving_mask & (1 << i) == 0 {
            continue;
        }
        let Some(w) = wallets.get(i) else { return gap("ptdh-mask-bit", "a receiving-mask bit past the identity's wallets (an invariant of the official code)") };
        let mut word = [0u8; 32];
        word[12..].copy_from_slice(w);
        if let Some(wv) = ov.get(&holder_key(ADDRESS, &word)) {
            let Some(wh) = Holder::dec(&wv) else { return gap("ptdh-holder-layout", "a wallet's PtdhHolder does not decode") };
            total += u128::from(wh.in_u) + u128::from(wh.in_a);
            total += in_records(ov, ADDRESS, &word, &wh, wave, decision)?;
        }
    }
    Ok(total)
}

/// The identity's BoundAt list in index order (`bindings::bound_wallets`): `n` is the principal's wallet count.
pub fn bound_at_wallets(ov: &Ov, p: &B32, n: u32) -> Result<Vec<[u8; 20]>, RollGap> {
    (0..n.min(255))
        .map(|i| {
            let Some(v) = ov.get(&key(0x010a, &[p, &[i as u8]])) else { return gap("bound-at-absent", format!("BoundAt index {i} below wallets {n} has no record")) };
            Rd::val(&v).and_then(|mut r| r.addr()).ok_or(RollGap { name: "bound-at-layout", need: "BoundAt does not decode".into() })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state_predict::View;
    use std::collections::BTreeMap;

    struct Mem(BTreeMap<Vec<u8>, Vec<u8>>);
    impl View for Mem {
        fn get(&self, k: &[u8]) -> Option<Vec<u8>> {
            self.0.get(k).cloned()
        }
        fn scan(&self, pre: &[u8]) -> Vec<(Vec<u8>, Vec<u8>)> {
            self.0.range(pre.to_vec()..).take_while(|(k, _)| k.starts_with(pre)).map(|(k, v)| (k.clone(), v.clone())).collect()
        }
    }

    const G: B32 = [0x91; 32];
    const GRANT: B32 = [0x92; 32];

    fn world(used: [u64; 3]) -> BTreeMap<Vec<u8>, Vec<u8>> {
        let mut m = BTreeMap::new();
        let gr = Grant { grantor: G, amount: 500, used_rep: used[0], used_nic: used[1], used_wave_rep: used[2], status: ACTIVE, ..Grant::default() };
        m.insert(grant_key(&GRANT), gr.enc());
        let h = Holder { grants_out: 1, used_rep: used[0], used_nic: used[1], used_wave_rep: used[2], ..Holder::default() };
        m.insert(holder_key(PRINCIPAL, &G), h.enc());
        m
    }

    #[test]
    fn layouts_roundtrip_at_the_official_widths() {
        let h = Holder { out_u: 1, in_a: 9, grants_out: 3, receiving_mask: 5, checked_day: 7, ..Holder::default() };
        assert_eq!(h.enc().len(), Holder::LEN);
        assert_eq!(Holder::dec(&h.enc()), Some(h));
        let g = Grant { grantor: G, amount: 5, status: ACTIVE, list_index: 4, ..Grant::default() };
        assert_eq!(g.enc().len(), Grant::LEN);
        assert_eq!(Grant::dec(&g.enc()), Some(g));
        // grantsOut sits at 108..112, as merge_ratings reads it
        assert_eq!(u32::from_be_bytes(Holder { grants_out: 6, ..Holder::default() }.enc()[108..112].try_into().unwrap()), 6);
    }

    #[test]
    fn the_scan_lowers_used_by_its_cut_in_every_matter() {
        for m in [REP, NIC, WAVE_REP] {
            let mut u = [0u64; 3];
            u[m as usize - 1] = 400;
            let base = Mem(world(u));
            let mut ov = Ov { prior: &base, m: Default::default() };
            assert_eq!(scan_cut(&mut ov, &G, m, &GRANT, 150), Ok(true));
            let gr = Grant::dec(&ov.get(&grant_key(&GRANT)).unwrap()).unwrap();
            let h = Holder::dec(&ov.get(&holder_key(PRINCIPAL, &G)).unwrap()).unwrap();
            assert_eq!((gr.used_mut_for_test(m), h.used(m).unwrap()), (250, 250), "matter {m}");
            assert_eq!(scan_cut(&mut ov, &G, m, &[0; 32], 10), Ok(false), "a wallet's rating");
            assert_eq!(scan_cut(&mut ov, &G, m, &[0x6a; 32], 10), Ok(false), "a session key's");
        }
    }

    #[test]
    fn an_emptied_summary_is_deleted_and_the_price_follows_the_grant() {
        let base = Mem(world([300, 0, 0]));
        let mut ov = Ov { prior: &base, m: Default::default() };
        assert_eq!(proxy_extra(&ov, &G, &[0; 32]), Ok(0));
        assert_eq!(proxy_extra(&ov, &G, &[0x6a; 32]), Ok(VIA_READ), "a session key's id: no grant, one read");
        assert_eq!(proxy_extra(&ov, &G, &GRANT), Ok(VIA_READ + PROXIED));
        assert_eq!(40_500 + VIA_READ + PROXIED, 50_000);
        // the summary keeps grantsOut 1, so it stays; lowering used to 0 leaves it present
        scan_cut(&mut ov, &G, REP, &GRANT, 300).unwrap();
        assert!(ov.get(&holder_key(PRINCIPAL, &G)).is_some());
        // with nothing else set, an empty summary goes (checkedDay alone does not keep it)
        let mut h = Holder::dec(&ov.get(&holder_key(PRINCIPAL, &G)).unwrap()).unwrap();
        h.grants_out = 0;
        h.checked_day = 4;
        put_holder(&mut ov, PRINCIPAL, &G, &h);
        assert!(ov.get(&holder_key(PRINCIPAL, &G)).is_none());
    }

    #[test]
    fn the_credit_reads_as_far_as_the_need_requires() {
        let (wave, dec) = ([0x77; 32], [0x78; 32]);
        let p = [0x41; 32];
        let mut m = BTreeMap::new();
        let h = Holder { out_u: 100, held_a: 20, in_u: 5, narrow_keys: 1, in_keys: 2, receiving_mask: 1, ..Holder::default() };
        m.insert(holder_key(PRINCIPAL, &p), h.enc());
        m.insert(key(0x0814, &[&p, &[KEY_DECISION], &dec]), W::rec(0x0814).u64(30).u64(10).done());
        m.insert(key(0x0815, &[&[PRINCIPAL], &p, &[KEY_WAVE], &wave]), W::rec(0x0815).u64(7).u32(1).done());
        let w = [0x55u8; 20];
        let mut word = [0u8; 32];
        word[12..].copy_from_slice(&w);
        m.insert(holder_key(ADDRESS, &word), Holder { in_u: 11, ..Holder::default() }.enc());
        let m = Mem(m);
        let ov = Ov { prior: &m, m: Default::default() };
        // out = 100 + 20 + 30 + 10 = 160; own' = max(0, 1000 - 160) + 5 = 845
        assert_eq!(credit(&ov, &p, &[w], &wave, &dec, 1_000, 800), Ok(845), "a need within own' is answered with own'");
        // past it: + the In under the wave (7) + the wallet's holder (11)
        assert_eq!(credit(&ov, &p, &[w], &wave, &dec, 1_000, u128::MAX), Ok(845 + 7 + 11));
        // a cap below out gives 0 of its own
        assert_eq!(credit(&ov, &p, &[w], &wave, &dec, 100, u128::MAX), Ok(5 + 7 + 11));
        assert_eq!(credit(&ov, &[0x42; 32], &[w], &wave, &dec, 1_000, 5), Ok(1_000), "no summary: the plain cap");
        assert_eq!(room_reads(&ov, &p), Ok(1 + 2 + 2 + 3));
        assert_eq!(room_reads(&ov, &[0x42; 32]), Ok(1));
    }

    impl Grant {
        fn used_mut_for_test(&self, m: u8) -> u64 {
            match m { REP => self.used_rep, NIC => self.used_nic, _ => self.used_wave_rep }
        }
    }
}
