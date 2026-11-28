//! State-write predictors beyond the vote/credit/FFG slice of `state_predict` (ported from the spec's `tools/write_set_check.py` predictors):
//! section-4 grants (V11.1), the roster-scan pass and 0c16 (V11.3), the 0001/010d binding scan (V11.5), the settlement-index registry
//! (0914/0915/0917/0916/0910 total, registry_check.py), identity numbering (0003/0004/0005), 0916 header at 0912 creation (V12.1) and the
//! zeroed units of non-attesters (V12.4).
//!
//! Named inputs taken from the real commit (`Ctx::real`), exactly as the Python predictors take them (STATE-TRANSITION V12):
//! the account weight written at join / by the scan pass (a TDH leaf), the scan pace (remaining count in the real 0c16), which
//! (account, key) pairs the registration pass registers in a block (the real 0917 puts), and the identity-number address
//! (the real 0005 key). Everything else is derived from the pre-state and the block body.
use crate::hash::B32;
use crate::state_predict::{Ctx, Rec};
use std::collections::BTreeMap;

pub type Ops = BTreeMap<Vec<u8>, Option<Vec<u8>>>;

/// Overlay of the predicted ops over the pre-state.
pub struct Ov<'a> {
    pub prior: &'a Rec,
    pub m: Ops,
}

impl<'a> Ov<'a> {
    pub fn get(&self, k: &[u8]) -> Option<Vec<u8>> {
        match self.m.get(k) {
            Some(v) => v.clone(),
            None => self.prior.get(k).cloned(),
        }
    }
    pub fn put(&mut self, k: Vec<u8>, v: Vec<u8>) {
        self.m.insert(k, Some(v));
    }
    pub fn del(&mut self, k: Vec<u8>) {
        self.m.insert(k, None);
    }
    /// Live records whose key starts with `pre` (pre-state merged with the overlay), ascending.
    pub fn scan(&self, pre: &[u8]) -> Vec<(Vec<u8>, Vec<u8>)> {
        let mut r: BTreeMap<Vec<u8>, Vec<u8>> = self.prior.range(pre.to_vec()..).take_while(|(k, _)| k.starts_with(pre)).map(|(k, v)| (k.clone(), v.clone())).collect();
        for (k, v) in self.m.range(pre.to_vec()..).take_while(|(k, _)| k.starts_with(pre)) {
            match v {
                Some(v) => r.insert(k.clone(), v.clone()),
                None => r.remove(k),
            };
        }
        r.into_iter().collect()
    }
}

pub fn u32at(v: &[u8], o: usize) -> u32 {
    u32::from_be_bytes(v[o..o + 4].try_into().unwrap())
}
pub fn u64at(v: &[u8], o: usize) -> u64 {
    u64::from_be_bytes(v[o..o + 8].try_into().unwrap())
}
pub fn key(fam: u16, parts: &[&[u8]]) -> Vec<u8> {
    let mut k = fam.to_be_bytes().to_vec();
    for p in parts {
        k.extend_from_slice(p);
    }
    k
}
pub fn val(fam: u16, parts: &[&[u8]]) -> Vec<u8> {
    let mut v = fam.to_be_bytes().to_vec();
    v.extend([0, 1]);
    for p in parts {
        v.extend_from_slice(p);
    }
    v
}
pub fn real_put<'a>(cx: &'a Ctx, k: &[u8]) -> Option<&'a Vec<u8>> {
    cx.real?.get(k)?.as_ref()
}

/// Section 4 grants (V11.1), 0c16 candidate count.
pub fn grants(b: &crate::body::Body, ov: &mut Ov, cx: &Ctx, slot: u64, applied: u32, f16: &mut [u32; 5]) {
    let ms = crate::state::GENESIS_MS + slot * crate::state::SLOT_MS;
    let day = (ms / 86_400_000) as u32;
    let Some(items) = b.sections.iter().find(|s| s.0 == 4) else { return };
    for it in &items.1 {
        let Ok(crate::auth::Item::Grant(g)) = crate::auth::parse_item(it) else { continue };
        let mut a32 = [0u8; 32];
        a32[12..].copy_from_slice(&g.account);
        let k12 = key(0x0c12, &[&a32]);
        let old = ov.get(&k12);
        let total = old.as_ref().map(|o| o[69]).unwrap_or(0);
        let mut oldkeys: Vec<(B32, Vec<u8>)> = vec![];
        for sl in 0..total {
            let Some(r14) = ov.get(&key(0x0c14, &[&a32, &[sl]])) else { continue };
            let kid: B32 = r14[4..36].try_into().unwrap();
            if let Some(r13) = ov.get(&key(0x0c13, &[&kid])) {
                oldkeys.push((kid, r13));
            }
        }
        let want: Vec<(B32, &crate::auth::GrantKey)> = g.keys.iter().map(|k| (crate::auth::key_id(&k.pubkey), k)).collect();
        let mut listed: Vec<(B32, [u8; 48], u16)> = vec![];
        for (kid, rec) in &oldkeys {
            if let Some((_, k)) = want.iter().find(|w| w.0 == *kid) {
                let mut v = rec[..84].to_vec();
                v.extend(k.bps.to_be_bytes());
                v.push(1);
                v.extend(&rec[87..]);
                ov.put(key(0x0c13, &[kid]), v);
                listed.push((*kid, k.pubkey, k.bps));
            } else {
                let mut v = rec[..86].to_vec();
                v.push(2);
                v.extend(day.to_be_bytes());
                v.extend(&rec[91..]);
                ov.put(key(0x0c13, &[kid]), v);
            }
        }
        let mut nxt = total;
        for (kid, k) in &want {
            if oldkeys.iter().any(|o| o.0 == *kid) {
                continue;
            }
            ov.put(key(0x0c13, &[kid]), val(0x0c13, &[&a32, &k.pubkey, &k.bps.to_be_bytes(), &[1], &day.to_be_bytes(), &[nxt]]));
            ov.put(key(0x0c14, &[&a32, &[nxt]]), val(0x0c14, &[kid]));
            listed.push((*kid, k.pubkey, k.bps));
            nxt += 1;
        }
        listed.sort_by(|a, b| a.0.cmp(&b.0));
        let mut v21 = val(0x0c21, &[&(listed.len() as u32).to_be_bytes()]);
        for (_, pk, bps) in &listed {
            v21.extend(pk);
            v21.extend(bps.to_be_bytes());
        }
        v21.extend(0u32.to_be_bytes());
        ov.put(key(0x0c21, &[&a32]), v21);
        ov.put(key(0x0c24, &[&a32]), val(0x0c24, &[&[1], &g.ref_number.to_be_bytes(), &g.version.to_be_bytes()]));
        // the account weight at join (a TDH leaf of the applied day) is an input taken from the real record
        let wt: [u8; 8] = match real_put(cx, &k12) {
            Some(r) if r.len() == 102 => r[74..82].try_into().unwrap(),
            _ => old.as_ref().map(|o| o[74..82].try_into().unwrap()).unwrap_or([0; 8]),
        };
        let (num, tl): (u32, [u8; 8]);
        if old.is_none() {
            f16[3] += 1;
            num = f16[3];
            tl = [0; 8];
            ov.put(key(0x0904, &[&g.account]), val(0x0904, &[]));
        } else {
            let o = old.as_ref().unwrap();
            num = u32at(o, 70);
            tl = o[94..102].try_into().unwrap();
        }
        let v12 = val(0x0c12, &[&g.version.to_be_bytes(), &day.to_be_bytes(), &g.account, &[0u8; 32], &[listed.len() as u8, nxt], &num.to_be_bytes(), &wt, &applied.to_be_bytes(), &ms.to_be_bytes(), &tl]);
        ov.put(k12, v12);
        let k15 = key(0x0c15, &[&(num - 1).to_be_bytes()]);
        let o15 = ov.get(&k15);
        let flag = o15.as_ref().map(|o| o[45]).unwrap_or(1);
        let t_last: [u8; 8] = o15.as_ref().map(|o| o[54..62].try_into().unwrap()).unwrap_or([0; 8]);
        ov.put(k15, val(0x0c15, &[&a32, &wt, &[listed.len() as u8, flag], &ms.to_be_bytes(), &t_last, &[0; 4]]));
    }
}

/// 010d binding scan and 0001 are handled in `state_predict` (0001) and here (010d). Returns the new 010d value if it is written.
pub fn bind_scan(ov: &mut Ov, applied: u32) -> Option<Vec<u8>> {
    let k10d = key(0x010d, &[]);
    let o = ov.prior.get(&k10d)?.clone();
    let (mut d0, mut ph, mut stp, mut done) = (u32at(&o, 4), o[8], u64at(&o, 9), u32at(&o, 17));
    let mut pairs = o[21..].to_vec();
    if d0 == 0 && applied > done {
        // start the block after the apply: phase 1 step 1, roots copied from the day's item (0d03[applied] = tag | item[6..])
        let it = ov.get(&key(0x0d03, &[&applied.to_be_bytes()]))?;
        let o_ = 2 + 4 + 8 + 32 + 8 + 32 + 8 - 2;
        pairs = it[o_..o_ + 36].to_vec();
        pairs.extend(&it[it.len() - 108..]);
        d0 = applied;
        ph = 1;
        stp = 1;
    } else if d0 != 0 {
        if stp < 4 {
            stp += 1;
        } else if ph == 1 {
            ph = 2;
            stp = 1;
        } else {
            done = d0;
            d0 = 0;
            ph = 0;
            stp = 0;
            pairs = vec![0; pairs.len()];
        }
    } else {
        return None;
    }
    let v = val(0x010d, &[&d0.to_be_bytes(), &[ph], &stp.to_be_bytes(), &done.to_be_bytes(), &pairs]);
    ov.put(k10d, v.clone());
    Some(v)
}

/// Roster-scan pass (V11.3): starts when the applied day is newer than the last scanned day and 010d is idle for it; then descending index.
/// The pace (how many candidates are processed in this block) is an input: the remaining count of the real 0c16.
pub fn scan_pass(ov: &mut Ov, cx: &Ctx, applied: u32, f16: &mut [u32; 5], k10d_post: Option<&Vec<u8>>) {
    let b10 = k10d_post.cloned().or_else(|| ov.prior.get(&key(0x010d, &[])).cloned());
    let idle = b10.map(|b| u32at(&b, 4) == 0 && u32at(&b, 17) == applied).unwrap_or(false);
    let Some(r16) = real_put(cx, &key(0x0c16, &[])) else { return };
    if f16[0] == 0 && idle && applied > f16[2] {
        f16[0] = applied;
        f16[1] = f16[3];
    }
    if f16[0] != 0 {
        let rem_after = if u32at(r16, 4) != 0 { u32at(r16, 8) } else { 0 };
        let mut i = f16[1];
        while i > rem_after {
            i -= 1;
            let Some(o15) = ov.get(&key(0x0c15, &[&i.to_be_bytes()])) else { continue };
            let k12 = key(0x0c12, &[&o15[4..36]]);
            let Some(o12) = ov.get(&k12) else { continue };
            let Some(rw) = real_put(cx, &k12) else { continue };
            let wt: [u8; 8] = rw[74..82].try_into().unwrap();
            let mut v = o12.clone();
            v[74..82].copy_from_slice(&wt);
            v[82..86].copy_from_slice(&f16[0].to_be_bytes());
            ov.put(k12, v);
            if o15[36..44] != wt {
                let mut v = o15.clone();
                v[36..44].copy_from_slice(&wt);
                ov.put(key(0x0c15, &[&i.to_be_bytes()]), v);
            }
        }
        f16[1] = rem_after;
        if rem_after == 0 {
            f16[0] = 0;
            f16[2] = applied;
        }
    }
}

/// Settlement-index registrations (registry_check.py): the (account, key) pairs are the real 0917 puts of the commit.
pub fn registry(ov: &mut Ov, cx: &Ctx, day: u32, day_roll: bool) {
    let Some(real) = cx.real else { return };
    let k10 = key(0x0910, &[]);
    let regs: Vec<(Vec<u8>, Vec<u8>, B32)> = real.iter().filter(|(k, v)| k.len() == 38 && k[0] == 0x09 && k[1] == 0x17 && v.is_some()).map(|(k, v)| (k[2..34].to_vec(), k[34..38].to_vec(), v.as_ref().unwrap()[4..36].try_into().unwrap())).collect();
    for (acct, n4, kid) in regs {
        let n = u32::from_be_bytes(n4.clone().try_into().unwrap());
        ov.put(key(0x0917, &[&acct, &n4]), val(0x0917, &[&kid]));
        let mut r10 = ov.get(&k10).unwrap();
        match ov.get(&key(0x0914, &[&acct])) {
            None => {
                let idx = u32at(&r10, 12);
                ov.put(key(0x0914, &[&acct]), val(0x0914, &[&idx.to_be_bytes(), &(n + 1).to_be_bytes()]));
                ov.put(key(0x0915, &[&idx.to_be_bytes()]), val(0x0915, &[&acct]));
                r10[12..16].copy_from_slice(&(idx + 1).to_be_bytes());
                ov.put(k10.clone(), r10);
            }
            Some(o14) => {
                let mut v = o14.clone();
                v[8..12].copy_from_slice(&(n + 1).to_be_bytes());
                ov.put(key(0x0914, &[&acct]), v);
            }
        }
        ov.put(key(0x0916, &[&acct, &kid]), val(0x0916, &[&n.to_be_bytes(), &day.to_be_bytes(), &(day - 1).to_be_bytes(), &[0u8; 80]]));
    }
    // day roll: the cursor's third count takes the account count of the closing day's roster (0c17[D-1].accounts)
    if day_roll {
        if let (Some(r17), Some(mut r10)) = (ov.get(&key(0x0c17, &[&(day - 1).to_be_bytes()])), ov.get(&k10)) {
            let want: [u8; 4] = r17[72..76].try_into().unwrap();
            if r10[24..28] != want {
                r10[24..28].copy_from_slice(&want);
                ov.put(k10, r10);
            }
        }
    }
}

/// Identity numbering (0003/0004/0005): the address that gets the number is taken from the real 0005 key.
pub fn numbering(ov: &mut Ov, cx: &Ctx) {
    let Some(real) = cx.real else { return };
    let k3 = real.keys().find(|k| k.len() > 2 && k[0] == 0 && k[1] == 3).cloned();
    let (Some(k3), Some(seq)) = (k3, cx.seq) else { return };
    let a5: Vec<&Vec<u8>> = real.keys().filter(|k| k.len() > 3 && k[0] == 0 && k[1] == 5 && k[2] == 3).collect();
    let k4 = real.keys().find(|k| k.len() > 3 && k[0] == 0 && k[1] == 4 && k[2] == 3);
    let (Some(old3), 1, Some(k4)) = (ov.get(&k3), a5.len(), k4) else { return };
    let num = u64at(&old3, 4);
    let acct = a5[0][a5[0].len() - 32..].to_vec();
    ov.put(k3, val(0x0003, &[&(num + 1).to_be_bytes()]));
    let mut kk = vec![0, 4, 3];
    kk.extend(&num.to_be_bytes().iter().fold(vec![0u8; k4.len() - 3 - 8], |mut a, x| { a.push(*x); a }));
    ov.put(kk, val(0x0004, &[&acct, &seq.to_be_bytes()]));
    ov.put(a5[0].clone(), val(0x0005, &[&num.to_be_bytes(), &seq.to_be_bytes()]));
}

/// V12.1: a new 0912 unit of a key that has a 0916 record sets the record's `b` to the unit's day (blocks that settle nothing).
pub fn unit_header(ov: &mut Ov) {
    let news: Vec<(Vec<u8>, Vec<u8>)> = ov.m.iter().filter(|(k, v)| k.len() == 38 && k[0] == 0x09 && k[1] == 0x12 && v.is_some() && !ov.prior.contains_key(*k)).map(|(k, v)| (k.clone(), v.clone().unwrap())).collect();
    for (k, v) in news {
        let k16 = key(0x0916, &[&v[4..36], &k[6..38]]);
        if let Some(o16) = ov.prior.get(&k16) {
            let mut n = o16.clone();
            n[8..12].copy_from_slice(&k[2..6]);
            ov.put(k16, n);
        }
    }
}

/// V12.4: in the block that prunes the attest signer set of TDH day `a` (0924 deletes), every nonzero unit 0912[a||key] of a key that is not in the
/// signer set of `a` is rewritten with proposals = 0 and weight = 0.
pub fn zero_units(ov: &mut Ov, tdh: &[(Vec<u8>, Option<Vec<u8>>)]) {
    let mut days: Vec<u32> = tdh.iter().filter(|(k, v)| k.len() == 38 && k[0] == 0x09 && k[1] == 0x24 && v.is_none()).map(|(k, _)| u32at(k, 2)).collect();
    days.sort();
    days.dedup();
    for a in days {
        let mut signers: std::collections::BTreeSet<Vec<u8>> = ov.prior.range(key(0x0924, &[&a.to_be_bytes()])..).take_while(|(k, _)| k.starts_with(&key(0x0924, &[&a.to_be_bytes()]))).map(|(k, _)| k[6..].to_vec()).collect();
        for (k, v) in tdh {
            if k.len() == 38 && k[0] == 0x09 && k[1] == 0x24 && u32at(k, 2) == a && v.is_some() {
                signers.insert(k[6..].to_vec());
            }
        }
        for (k, v) in ov.scan(&key(0x0912, &[&a.to_be_bytes()])) {
            if !signers.contains(&k[6..]) && v[36..56] != [0u8; 20] && ov.prior.contains_key(&k) {
                let mut z = v[..36].to_vec();
                z.extend([0u8; 20]);
                z.extend(&v[56..]);
                ov.put(k, z);
            }
        }
    }
}

/// Clean-up of the first finished round of 0d0c (tdh_round_check.py): once `b < day` or `a < applied`, n entries leave from the tail of the round's
/// signer index per block (0d0b, 0d07, and the tally records 0d05/0d06 of the removed signers); the last chunk deletes 0d0a and 0d08 and drops the round.
/// n is budget-limited: 47 per block, 1 per block while the settlement walk uses the budget (STATE-TRANSITION V12.3).
pub fn tdh_clean(ov: &mut Ov, day: u32, applied: u32, walk: bool) {
    let Some(lst) = ov.get(&key(0x0d0c, &[])) else { return };
    let nround = u32at(&lst, 4);
    if nround == 0 {
        return;
    }
    let (a, b) = (u32at(&lst, 8), u32at(&lst, 12));
    let dk = lst[8..16].to_vec();
    if !(b < day || a < applied) {
        return;
    }
    let k0a = key(0x0d0a, &[&dk]);
    let Some(c) = ov.get(&k0a) else { return };
    let cnt = u32at(&c, 4);
    let n = if walk { 1 } else { cnt.min(47) };
    for idx in cnt - n..cnt {
        let Some(r0b) = ov.get(&key(0x0d0b, &[&dk, &idx.to_be_bytes()])) else { continue };
        let kid = r0b[4..36].to_vec();
        let Some(o7) = ov.get(&key(0x0d07, &[&dk, &kid])) else { continue };
        ov.del(key(0x0d0b, &[&dk, &idx.to_be_bytes()]));
        ov.del(key(0x0d07, &[&dk, &kid]));
        ov.del(key(0x0d05, &[&dk, &o7[4..36]]));
        ov.del(key(0x0d06, &[&dk, &o7[36..68]]));
    }
    if cnt - n > 0 {
        ov.put(k0a, val(0x0d0a, &[&(cnt - n).to_be_bytes()]));
    } else {
        ov.del(k0a);
        ov.del(key(0x0d08, &[&dk]));
        ov.put(key(0x0d0c, &[]), val(0x0d0c, &[&(nround - 1).to_be_bytes(), &lst[16..]]));
    }
}
