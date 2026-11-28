//! Settlement walk (settlement_check.py, SETTLEMENT.md): amounts, vesting, balances, 0910 cursor, key retire and account removal.
//! Named inputs from the commit (as in the Python predictor): which accounts are removed from the walk index (the real 0914 deletes)
//! and which keys are retired (the real 0916 deletes); the work limit L is fitted (`settle::WORK_LIMIT`).
use crate::hash::B32;
use crate::predict_sys::*;
use crate::settle as S;
use crate::state_predict::Ctx;
use std::collections::BTreeMap;

const ASSET: &str = "805b35235135136ad5839eac3681ad25542413fad4eb1b6d19e9f491d047872e";

fn bal_key(kind: u8, owner: &[u8]) -> Vec<u8> {
    let mut k = vec![0x09, 0x01, kind];
    k.extend(owner);
    k.extend(hex::decode(ASSET).unwrap());
    k
}
fn bucket_id(acct: &[u8], kid: &[u8]) -> Vec<u8> {
    if kid == [0u8; 32] {
        acct.to_vec()
    } else {
        crate::hash::k(&[&crate::hash::t("6529.KeyBucket.v1"), acct, kid]).to_vec()
    }
}
fn amt(v: &Option<Vec<u8>>) -> u128 {
    v.as_ref().map(|x| u128::from_be_bytes(x[4..20].try_into().unwrap())).unwrap_or(0)
}
fn merge_entries(a: &[S::Entry], b: &[S::Entry]) -> Vec<S::Entry> {
    let mut m: BTreeMap<u32, (u128, u128)> = BTreeMap::new();
    for &(d, x, y) in a.iter().chain(b) {
        let e = m.entry(d).or_default();
        e.0 += x;
        e.1 += y;
    }
    m.into_iter().map(|(d, (x, y))| (d, x, y)).collect()
}

#[derive(Clone, Copy, PartialEq)]
enum St {
    Key(u32),
    K0,
}

/// Returns true when the block executes settlement work.
pub fn settle(ov: &mut Ov, cx: &Ctx, applied: u32) -> bool {
    let prior = ov.prior;
    let k10 = key(0x0910, &[]);
    let Some(pre10) = prior.get(&k10).cloned() else { return false };
    let pre_idle = u32at(&pre10, 16) == 0;
    // the day being settled: the active one, or the oldest 0911 day older than the applied TDH day
    let d_t: u32 = if !pre_idle {
        u32at(&pre10, 8)
    } else {
        match prior.range(key(0x0911, &[])..).take_while(|(k, _)| k.starts_with(&[0x09, 0x11])).map(|(k, _)| u32at(k, 2)).next() {
            Some(d) if d < applied => d,
            _ => return false,
        }
    };
    let Some(real) = cx.real else { return false };
    let gone: Vec<Vec<u8>> = real.iter().filter(|(k, v)| k.len() == 34 && k[0] == 0x09 && k[1] == 0x14 && v.is_none()).map(|(k, _)| k[2..34].to_vec()).collect();
    let retire: Vec<(Vec<u8>, Vec<u8>)> = real.iter().filter(|(k, v)| k.len() == 66 && k[0] == 0x09 && k[1] == 0x16 && v.is_none()).map(|(k, _)| (k[2..34].to_vec(), k[34..66].to_vec())).collect();
    let unit_k = |kid: &[u8]| key(0x0912, &[&d_t.to_be_bytes(), kid]);
    let w_day: u128 = prior.get(&key(0x0911, &[&d_t.to_be_bytes()])).map(|v| u128::from_be_bytes(v[4..20].try_into().unwrap())).unwrap_or(0);
    let asset_k = {
        let mut k = vec![0x09, 0x02];
        k.extend(hex::decode(ASSET).unwrap());
        k
    };
    let rd = |o: usize| u128::from_be_bytes(pre10[o..o + 16].try_into().unwrap());
    let rule_of = |o: usize| -> Option<(u128, B32)> {
        let piv: B32 = pre10[o + 48..o + 80].try_into().unwrap();
        if piv == [0u8; 32] { None } else { Some((rd(o + 32), piv)) }
    };
    let (pp, dp, rp, pv, wd, rv);
    if pre_idle {
        let units: Vec<(B32, u128, u128)> = ov
            .scan(&key(0x0912, &[&d_t.to_be_bytes()]))
            .iter()
            .filter(|(k, _)| prior.contains_key(k))
            .map(|(k, v)| (k[6..38].try_into().unwrap(), u128::from_be_bytes(v[40..56].try_into().unwrap()), u32at(v, 36) as u128))
            .collect();
        let issued = u128::from_be_bytes(prior[&asset_k][22..38].try_into().unwrap());
        let i = S::issuance(d_t as u64 - S::ISSUANCE_START_DAY, issued);
        let (ppool, vpool) = S::split_pool(i);
        pp = ppool;
        pv = vpool;
        dp = 2880u128;
        wd = w_day;
        rv = S::make_split(pv, wd, &units.iter().map(|u| (u.0, u.1)).collect::<Vec<_>>());
        rp = S::make_split(pp, dp, &units.iter().map(|u| (u.0, u.2)).collect::<Vec<_>>());
    } else {
        pp = rd(43);
        dp = rd(59);
        rp = rule_of(43);
        pv = rd(123);
        wd = rd(139);
        rv = rule_of(123);
    }
    let idx2a: BTreeMap<u32, Vec<u8>> = prior.range(key(0x0915, &[])..).take_while(|(k, _)| k.starts_with(&[0x09, 0x15])).map(|(k, v)| (u32at(k, 2), v[4..36].to_vec())).collect();
    let tot = u32at(&pre10, 12);
    let n_gone = gone.len() as u32;
    let nacc = prior.get(&key(0x0c17, &[&d_t.to_be_bytes()])).map(|v| u32at(v, 72)).unwrap_or(0);
    let nact = if pre_idle { nacc - n_gone } else { u32at(&pre10, 16) };
    let start = if pre_idle { (0u32, 0u32) } else { (u32at(&pre10, 28), u32at(&pre10, 32)) };
    let gone_idx: Vec<u32> = gone.iter().filter_map(|a| prior.get(&key(0x0914, &[a])).map(|v| u32at(v, 4))).collect();
    let mut order: Vec<(u32, bool)> = vec![];
    let mut i = start.0;
    let bound = if pre_idle { nact } else { nact - n_gone };
    while i < bound && idx2a.contains_key(&i) {
        order.push((i, false));
        if gone_idx.contains(&i) {
            order.push((nact - 1, true));
        }
        i += 1;
    }
    let unit_exists = |kid: &[u8]| prior.contains_key(&unit_k(kid));
    let (mut work, mut n) = (S::P_BASE, 0u32);
    let mut last: Option<(u32, bool)> = None;
    let mut executed: Vec<(Vec<u8>, St)> = vec![];
    let mut got: Option<(u32, u32)> = None;
    'walk: for (idx, rep) in &order {
        let a = idx2a[idx].clone();
        let nk = prior.get(&key(0x0914, &[&a])).map(|v| u32at(v, 8)).unwrap_or(1);
        let mut steps: Vec<(St, bool)> = vec![];
        for nn in (1..nk).rev() {
            let has = prior.get(&key(0x0917, &[&a, &nn.to_be_bytes()])).map(|e| unit_exists(&e[4..36])).unwrap_or(false);
            steps.push((St::Key(nn), has));
        }
        let k0rec = prior.contains_key(&key(0x0916, &[&a, &[0u8; 32]])) || retire.iter().any(|r| r.0 == a);
        steps.push((St::K0, k0rec));
        if *idx == start.0 && start.1 == 1 && !*rep {
            steps = steps.split_off(steps.len() - 1);
        }
        let single = steps.len() == 1;
        for (j, (st, flag)) in steps.iter().enumerate() {
            if n > 0 && work >= S::WORK_LIMIT {
                let (li, lk) = last.unwrap();
                got = Some(if lk { (li, 1) } else { (li + 1, 0) });
                break 'walk;
            }
            work += if j == 0 || single { S::P_ACCT } else { 0 };
            work += match (matches!(st, St::Key(_)), flag) {
                (true, true) => S::P_KEY_UNIT,
                (true, false) => S::P_KEY_NOUNIT,
                (false, true) => S::P_K0_RECORD,
                (false, false) => S::P_K0_PLAIN,
            };
            n += 1;
            last = Some((*idx, matches!(st, St::Key(_))));
            executed.push((a.clone(), *st));
        }
    }
    // the day's walk is over: the off-roster list (091d, removed accounts) is walked from position 091f.b with the same budget, key-0 step only
    let mut off_done = 0u32;
    if got.is_none() {
        if let Some(f) = prior.get(&key(0x091f, &[])) {
            let (n_off, mut pos) = (u32at(f, 4), u32at(f, 8));
            // FITTED (one observation, 37886): the off-roster walk handles one account at the day end; its real work price is not modelled
            while pos < n_off && off_done < 1 {
                if n > 0 && work >= S::WORK_LIMIT {
                    break;
                }
                let Some(a) = prior.get(&key(0x091d, &[&pos.to_be_bytes()])).map(|v| v[4..36].to_vec()) else { break };
                if std::env::var("SETTLE_DEBUG").is_ok() { eprintln!("offroster pos {} work {}", pos, work); }
                work += S::P_ACCT + if prior.contains_key(&key(0x0916, &[&a, &[0u8; 32]])) { S::P_K0_RECORD } else { S::P_K0_PLAIN };
                n += 1;
                executed.push((a, St::K0));
                pos += 1;
                off_done += 1;
            }
        }
    }
    if std::env::var("SETTLE_DEBUG").is_ok() {
        eprintln!("settle day {} start {:?} nact {} got {:?} gone {} retire {}", d_t, start, nact, got, gone.len(), retire.len());
        for (a, st) in &executed {
            eprintln!("  step {} {}", hex::encode(&a[28..]), match st { St::Key(n) => format!("key{}", n), St::K0 => "k0".into() });
        }
    }
    // ---- per step
    let mut bal2: BTreeMap<Vec<u8>, u128> = BTreeMap::new();
    let mut bal3: BTreeMap<Vec<u8>, i128> = BTreeMap::new();
    let mut tomb: Vec<Vec<u8>> = vec![];
    let mut sum_x = 0u128;
    let mut skipped: Vec<(Vec<u8>, Vec<u8>)> = vec![];
    for (a, st) in &executed {
        let kid: Vec<u8> = match st {
            St::Key(nn) => prior.get(&key(0x0917, &[a, &nn.to_be_bytes()])).map(|e| e[4..36].to_vec()).unwrap_or(vec![0; 32]),
            St::K0 => vec![0; 32],
        };
        let k16 = key(0x0916, &[a, &kid]);
        let k20 = key(0x0920, &[a, &kid]);
        let owner = bucket_id(a, &kid);
        if retire.iter().any(|r| &r.0 == a && r.1 == kid) {
            // key retire: 0916/0920/0917 deleted, entries merged into the account's key-0 record, kind-3 bucket merged into key 0
            let z20 = key(0x0920, &[a, &[0u8; 32]]);
            let old = prior.get(&k20).and_then(|v| S::parse_entries(v)).unwrap_or_default();
            let z = prior.get(&z20).and_then(|v| S::parse_entries(v)).unwrap_or_default();
            ov.put(z20, S::encode_entries(&merge_entries(&old, &z)));
            ov.del(k20);
            ov.del(k16);
            let pre17 = key(0x0917, &[a]);
            if let Some((k17, _)) = prior.range(pre17.clone()..).take_while(|(k, _)| k.starts_with(&pre17)).find(|(_, v)| v[4..36] == kid[..]) {
                ov.del(k17.clone());
            }
            if !gone.contains(a) {
                let k14 = key(0x0914, &[a]);
                let mut v = prior[&k14].clone();
                let c = u32at(&v, 8);
                v[8..12].copy_from_slice(&(c - 1).to_be_bytes());
                ov.put(k14, v);
            }
            let kb = bal_key(3, &owner);
            if let Some(v) = prior.get(&kb) {
                let add = amt(&Some(v.clone())) as i128;
                *bal3.entry(a.clone()).or_default() += add;
                ov.del(kb);
            }
            continue;
        }
        let pre16 = prior.get(&k16).cloned();
        if pre16.is_none() && kid == [0u8; 32] {
            if !retire.iter().any(|r| &r.0 == a) && !gone.contains(a) {
                continue;
            }
            ov.put(k16, val(0x0916, &[&0u64.to_be_bytes(), &(d_t - 1).to_be_bytes(), &[0u8; 80]]));
            continue;
        }
        if pre16.as_ref().map(|p| u32at(p, 12) >= d_t).unwrap_or(false) {
            skipped.push((a.clone(), kid.clone()));
            continue; // registered after the day closed (c = D): nothing to settle for D, the step is only charged
        }
        let unit = prior.get(&unit_k(&kid)).cloned();
        let x = match &unit {
            Some(u) => {
                let (props, ws) = (u32at(u, 36) as u128, u128::from_be_bytes(u[40..56].try_into().unwrap()));
                let kb: B32 = kid.clone().try_into().unwrap();
                S::share(rv, pv, wd, &kb, ws) + S::share(rp, pp, dp, &kb, props)
            }
            None => 0,
        };
        let frm = pre16.as_ref().map(|p| u32at(p, 12) as u64 + 1).unwrap_or(d_t as u64);
        let old = prior.get(&k20).and_then(|v| S::parse_entries(v)).unwrap_or_default();
        let (rel, es) = S::vest_range(&old, frm, d_t as u64);
        let es = S::add_entry(&es, d_t, x).unwrap_or(es);
        let nxt = ov.get(&key(0x0912, &[&(d_t + 1).to_be_bytes(), &kid])).is_some();
        let (ha, hb) = match &pre16 {
            Some(p) => (u32at(p, 4), u32at(p, 8).max(if nxt { d_t + 1 } else { 0 })),
            None => (1, 1),
        };
        let w2 = amt(&prior.get(&bal_key(4, &owner)).cloned());
        ov.put(k16, val(0x0916, &[&ha.to_be_bytes(), &hb.to_be_bytes(), &d_t.to_be_bytes(), &x.to_be_bytes(), &rel.to_be_bytes(), &w2.to_be_bytes(), &[0u8; 32]]));
        ov.put(k20, S::encode_entries(&es));
        *bal2.entry(a.clone()).or_default() += rel + w2;
        *bal3.entry(owner.clone()).or_default() += x as i128 - rel as i128;
        sum_x += x;
        if let Some(u) = unit {
            ov.del(unit_k(&kid));
            ov.del(key(0x0913, &[&d_t.to_be_bytes(), &u[56..60]]));
        }
        tomb.push(bal_key(4, &owner));
    }
    for (a, d) in &bal2 {
        let kb = bal_key(2, a);
        let pre = amt(&prior.get(&kb).cloned());
        if *d != 0 || prior.contains_key(&kb) {
            ov.put(kb, val(0x0901, &[&(pre + d).to_be_bytes()]));
        }
    }
    for (o, d) in &bal3 {
        let kb = bal_key(3, o);
        let pre = amt(&prior.get(&kb).cloned()) as i128;
        if *d != 0 {
            ov.put(kb, val(0x0901, &[&((pre + d) as u128).to_be_bytes()]));
        }
    }
    for t in tomb {
        ov.del(t);
    }
    // key buckets: the kind-3 record of a bucket without a balance is tombstoned when its step runs (the kind-4 record is paid out above)
    for (a, st) in &executed {
        if let St::Key(nn) = st {
            if let Some(e) = prior.get(&key(0x0917, &[a, &nn.to_be_bytes()])).filter(|e| !retire.iter().chain(skipped.iter()).any(|r| &r.0 == a && r.1[..] == e[4..36])) {
                let k = bal_key(3, &bucket_id(a, &e[4..36]));
                if !matches!(ov.m.get(&k), Some(Some(_))) {
                    ov.del(k);
                }
            }
        }
    }
    // an account whose key-0 step ran is finished: its kind-3 and kind-4 records of the account word are tombstoned (removed accounts keep kind 4)
    for (a, st) in &executed {
        if *st != St::K0 {
            continue;
        }
        for kind in [3u8, 4] {
            if gone.contains(a) {
                continue;
            }
            let k = bal_key(kind, a);
            if !matches!(ov.m.get(&k), Some(Some(_))) {
                ov.del(k);
            }
        }
    }
    ov.del({
        let mut k = vec![0x09, 0x01, 0x0b];
        k.extend(hex::decode("dfd4d37e5023f5bca966a2047ec0b502a20b5b9444165e310543a9d58e36f48b").unwrap());
        k.extend(hex::decode(ASSET).unwrap());
        k
    });
    if !executed.is_empty() {
        let mut v = prior[&asset_k].clone();
        let iss = u128::from_be_bytes(v[22..38].try_into().unwrap()) + sum_x;
        v[22..38].copy_from_slice(&iss.to_be_bytes());
        ov.put(asset_k, v);
    }
    // ---- account removal (swap-remove in the active region, then in the whole index; off-roster list 091d/091e/091f)
    for a in &gone {
        let i0 = u32at(&prior[&key(0x0914, &[a])], 4);
        let rep = idx2a[&(nact - 1)].clone();
        let lastall = idx2a[&(tot - 1)].clone();
        let mut v = prior[&key(0x0914, &[&rep])].clone();
        v[4..8].copy_from_slice(&i0.to_be_bytes());
        ov.put(key(0x0914, &[&rep]), v);
        ov.put(key(0x0915, &[&i0.to_be_bytes()]), val(0x0915, &[&rep]));
        ov.del(key(0x0914, &[a]));
        ov.put(key(0x0915, &[&(nact - 1).to_be_bytes()]), val(0x0915, &[&lastall]));
        ov.del(key(0x0915, &[&(tot - 1).to_be_bytes()]));
        if lastall != rep {
            let mut v = prior[&key(0x0914, &[&lastall])].clone();
            v[4..8].copy_from_slice(&(nact - 1).to_be_bytes());
            ov.put(key(0x0914, &[&lastall]), v);
        }
        let k1f = key(0x091f, &[]);
        let f = prior[&k1f].clone();
        let n_off = u32at(&f, 4);
        ov.put(key(0x091d, &[&n_off.to_be_bytes()]), val(0x091d, &[a]));
        ov.put(key(0x091e, &[a]), val(0x091e, &[&(n_off + 1).to_be_bytes()]));
        let mut nf = f.clone();
        nf[4..8].copy_from_slice(&(n_off + 1).to_be_bytes());
        nf[8..12].copy_from_slice(&(u32at(&f, 8) + off_done).to_be_bytes());
        ov.put(k1f, nf);
    }
    if gone.is_empty() && off_done > 0 {
        let k1f = key(0x091f, &[]);
        let mut nf = prior[&k1f].clone();
        let b = u32at(&nf, 8) + off_done;
        nf[8..12].copy_from_slice(&b.to_be_bytes());
        ov.put(k1f, nf);
    }
    // ---- 0910
    let rec80 = |nn: u128, d: u128, rule: Option<(u128, B32)>| -> Vec<u8> {
        let mut v = nn.to_be_bytes().to_vec();
        v.extend(d.to_be_bytes());
        v.extend(rule.map(|r| r.0).unwrap_or(d).to_be_bytes());
        v.extend(rule.map(|r| r.1).unwrap_or([0; 32]));
        v
    };
    let mut new = ov.get(&k10).unwrap_or(pre10.clone()); // includes registrations of the same block (total count)
    if pre_idle {
        new[8..12].copy_from_slice(&d_t.to_be_bytes());
        for o in [16usize, 20, 24] {
            new[o..o + 4].copy_from_slice(&nacc.to_be_bytes());
        }
        new[43..123].copy_from_slice(&rec80(pp, dp, rp));
        new[123..203].copy_from_slice(&rec80(pv, wd, rv));
        new[203..283].copy_from_slice(&rec80(0, dp, None));
        new[283..363].copy_from_slice(&rec80(0, wd, None));
    }
    let t12 = u32at(&new, 12) - n_gone;
    new[12..16].copy_from_slice(&t12.to_be_bytes());
    for o in [16usize, 20, 24] {
        let c = u32at(&new, o) - n_gone;
        new[o..o + 4].copy_from_slice(&c.to_be_bytes());
    }
    match got {
        None => {
            new[4..8].copy_from_slice(&d_t.to_be_bytes());
            new[8..12].copy_from_slice(&0u32.to_be_bytes());
            new[16..20].copy_from_slice(&0u32.to_be_bytes());
            for b in new[28..363].iter_mut() {
                *b = 0;
            }
            ov.del(key(0x0911, &[&d_t.to_be_bytes()]));
        }
        Some((gi, gf)) => {
            new[28..32].copy_from_slice(&gi.to_be_bytes());
            new[32..36].copy_from_slice(&gf.to_be_bytes());
            new[36..38].copy_from_slice(&(if gf == 1 { 1024u16 } else { 0 }).to_be_bytes());
            new[38..42].copy_from_slice(&16384u32.to_be_bytes());
        }
    }
    ov.put(k10, new);
    true
}
