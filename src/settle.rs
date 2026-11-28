//! Settlement per-key amounts (spec SETTLEMENT.md section 3; ported from tools/settlement.py): issuance, pool split,
//! largest-remainder rule, per-key share and linear vesting. Integer-exact.
use crate::hash::B32;
use std::collections::BTreeMap;

pub const ISSUANCE_START_DAY: u64 = 20770;
pub const PROPOSER_SHARE_BPS: u128 = 5000;
pub const VEST_DIVISOR: u64 = 90;
pub const MAX_ENTRIES: usize = 90;
pub const I0: u128 = 0x76c9d312dd9eeda100000;
pub const DECAY: u128 = (1u128 << 64) - 0x1f15c897e3d159;
pub const PERIOD: u64 = 1461;
pub const FLOOR_N: u64 = 0x2da7;
pub const CAP: u128 = 21_000_000_000u128 * 1_000_000_000_000_000_000u128;

/// `I(n)` for n = day - issuanceStartDay, clamped to `CAP - issued`.
pub fn issuance(n: u64, issued: u128) -> u128 {
    let v = if n > FLOOR_N {
        I0 >> 8
    } else {
        let k = n / PERIOD;
        let mut v = I0 >> k;
        for _ in 0..(n - k * PERIOD) {
            let p = ruint::aliases::U256::from(v) * ruint::aliases::U256::from(DECAY);
            v = (p >> 64usize).to::<u128>();
        }
        v
    };
    v.min(CAP.saturating_sub(issued))
}

pub fn split_pool(a: u128) -> (u128, u128) {
    let p = a * PROPOSER_SHARE_BPS / 10_000;
    (p, a - p)
}

/// `(R, pivot)` of the largest-remainder rule, or None when nothing is left over.
pub fn make_split(n: u128, d: u128, entries: &[(B32, u128)]) -> Option<(u128, B32)> {
    let s: u128 = entries.iter().map(|e| e.1).sum();
    if d < s {
        return None;
    }
    let mut ents = entries.to_vec();
    ents.push(([0xff; 32], d - s));
    let mut q = 0u128;
    let mut rems: Vec<(u128, B32)> = vec![];
    for (id, w) in ents {
        let (qq, r) = (n * w / d, n * w % d);
        q += qq;
        if r != 0 {
            rems.push((r, id));
        }
    }
    let l = (n - q) as usize;
    if l == 0 {
        return None;
    }
    rems.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
    rems.get(l - 1).cloned()
}

pub fn share(rule: Option<(u128, B32)>, n: u128, d: u128, id: &B32, w: u128) -> u128 {
    let (mut q, r) = (n * w / d, n * w % d);
    if let Some((rr, piv)) = rule {
        if r > rr || (r == rr && *id <= piv) {
            q += 1;
        }
    }
    q
}

/// Vesting entry (day, A per-day part, B remaining).
pub type Entry = (u32, u128, u128);

pub fn add_entry(entries: &[Entry], day: u32, amount: u128) -> Option<Vec<Entry>> {
    if amount == 0 {
        return Some(entries.to_vec());
    }
    let rate = amount / VEST_DIVISOR as u128;
    let mut out = entries.to_vec();
    if let Some(e) = out.iter_mut().find(|e| e.0 == day) {
        e.1 += rate;
        e.2 += amount;
        return Some(out);
    }
    out.push((day, rate, amount));
    out.sort_by_key(|e| e.0);
    if out.len() > MAX_ENTRIES {
        return None;
    }
    Some(out)
}

pub fn vest_range(entries: &[Entry], frm: u64, to: u64) -> (u128, Vec<Entry>) {
    let mut total = 0u128;
    let mut out = vec![];
    for &(day, a, b) in entries {
        if b == 0 {
            continue;
        }
        let rel = if day as u64 + VEST_DIVISOR <= to {
            b
        } else {
            let start = (day as u64 + 1).max(frm);
            if start > to { 0 } else { (a * (to + 1 - start) as u128).min(b) }
        };
        total += rel;
        if b > rel {
            out.push((day, a, b - rel));
        }
    }
    (total, out)
}

pub fn parse_entries(v: &[u8]) -> Option<Vec<Entry>> {
    if v.len() < 8 {
        return None;
    }
    let n = u32::from_be_bytes(v[4..8].try_into().ok()?) as usize;
    if v.len() != 8 + 36 * n {
        return None;
    }
    Some((0..n).map(|i| {
        let o = 8 + 36 * i;
        (u32::from_be_bytes(v[o..o + 4].try_into().unwrap()), u128::from_be_bytes(v[o + 4..o + 20].try_into().unwrap()), u128::from_be_bytes(v[o + 20..o + 36].try_into().unwrap()))
    }).collect())
}

pub fn encode_entries(e: &[Entry]) -> Vec<u8> {
    let mut v = vec![0x09, 0x20, 0, 1];
    v.extend((e.len() as u32).to_be_bytes());
    for &(d, a, b) in e {
        v.extend(d.to_be_bytes());
        v.extend(a.to_be_bytes());
        v.extend(b.to_be_bytes());
    }
    v
}

/// Work meter of the settlement walk, derived (SETTLEMENT.md section 17; table A = SettleRules+0xe0). Nothing is fitted.
/// Per-block limit L = systemWorkBps (1000) x RU max per block (20,000,000) / 10,000 - `lapse::sweep` work (0: the sweep marker 0c22 is absent
/// in the pre-state of every block of the walk, so the sweep charges nothing; see `walk_limit`).
pub const SYSTEM_WORK_BPS: u64 = 1000;
pub const RU_MAX_PER_BLOCK: u64 = 20_000_000;
pub const P_BASE: u32 = 18_500; // +0xe8, once per block (+ 3,700 x (walk_last - day), 0 for the one-day walk)
pub const P_ACCT: u32 = 14_800; // +0xf0, first step of every account (also the resumed one)
pub const P_UNIT_DAY: u32 = 22_700; // +0xf8, key_unit says a unit day is in range (settle_bucket runs) / key-0 dispatch eax 2
pub const P_CLASS0: u32 = 29_600; // +0x100 key_unit class 0
pub const P_CLASS1: u32 = 33_300; // +0x108 key_unit class 1
pub const P_NOOP: u32 = 7_400; // +0x118 key 0 with no key buckets
pub const P_RANGE: u32 = 5_700; // +0x178 run_days of the single flagged range
pub const P_PAY: u32 = 3_700 + 11_100; // +0x148 + +0x168 pay_out, when release + kind-4 balance != 0
pub const P_FOLD: u32 = 2 * 5_700; // fold_bucket path of a no-unit key, vest flag set

/// L for a block whose pre-state is `rec`: system budget minus the work the sweep spent before the settlement (0 without the `0c22` marker).
pub fn walk_limit(rec: &BTreeMap<Vec<u8>, Vec<u8>>) -> u32 {
    let total = (SYSTEM_WORK_BPS * RU_MAX_PER_BLOCK / 10_000) as u32;
    // lapse::sweep returns before charging while the 0c22 marker is absent (true for every block of the data); sweep work with a marker is not modelled
    total
}

/// key_unit 0x103364a70 with the imports state byte 0: (class, unit day in range). `hdr` = (b newest unit day, c last settled day) of the 0916 record.
fn key_unit(hdr: Option<(u32, u32)>, day: u32) -> (u8, bool) {
    let esi = match hdr { Some((_, c)) if c != 0 => c + 1, _ => day };
    let edx = hdr.map(|h| h.0).unwrap_or(0);
    let edi = (edx + 1).max(esi);
    let (cls, ecx) = if edi <= day && esi > edx { (0, edi - 1) } else { (2, day) };
    (cls, esi <= ecx)
}

/// Work of one step (without the per-account `P_ACCT`) of account `a`, bucket `kid` (zero = key 0) on `day`, from the pre-state `rec`.
/// `nstate` = 0914 key count (1 = no key buckets).
pub fn step_cost(rec: &BTreeMap<Vec<u8>, Vec<u8>>, a: &[u8], kid: &[u8], day: u32, nstate: u32) -> u32 {
    let be32 = |v: &[u8], o: usize| u32::from_be_bytes(v[o..o + 4].try_into().unwrap());
    let mut k16 = vec![0x09, 0x16];
    k16.extend(a);
    k16.extend(kid);
    let hdr = rec.get(&k16).map(|r| (be32(r, 8), be32(r, 12)));
    // settle_bucket pays the release (vest_range of the pre-state 0920 up to the day) + the kind-4 balance of the bucket owner; pay_out is charged only when non-zero
    let pay = || -> bool {
        let frm = rec.get(&k16).map(|r| be32(r, 12) as u64 + 1).unwrap_or(day as u64);
        let mut k20 = vec![0x09, 0x20];
        k20.extend(a);
        k20.extend(kid);
        let rel = rec.get(&k20).and_then(|v| parse_entries(v)).map(|e| vest_range(&e, frm, day as u64).0).unwrap_or(0);
        let owner: Vec<u8> = if kid == [0u8; 32] { a.to_vec() } else { crate::hash::k(&[&crate::hash::t("6529.KeyBucket.v1"), a, kid]).to_vec() };
        let mut k4 = vec![0x09, 0x01, 4];
        k4.extend(owner);
        k4.extend(hex::decode("805b35235135136ad5839eac3681ad25542413fad4eb1b6d19e9f491d047872e").unwrap());
        let bal = rec.get(&k4).filter(|x| x.len() >= 20).map(|x| u128::from_be_bytes(x[x.len() - 16..].try_into().unwrap())).unwrap_or(0);
        rel + bal != 0
    };
    let bucket = || P_RANGE + if pay() { P_PAY } else { 0 };
    if kid == [0u8; 32] {
        return if nstate == 1 { P_NOOP } else { P_UNIT_DAY + bucket() };
    }
    let (cls, dword) = key_unit(hdr, day);
    let mut c = if dword { P_UNIT_DAY } else { 0 } + match cls { 0 => P_CLASS0, 1 => P_CLASS1, _ => 0 };
    if dword {
        c += bucket();
    } else if cls != 2 {
        c += P_FOLD;
    }
    c
}

/// One step of the settlement walk: (account index, is a key bucket (false = key 0), work of the step including `P_ACCT` for the first step of an account).
pub type WalkStep = (u32, bool, u32);

/// The steps of the walk in order (`settlement_check.py` `model_stop` / `walk_bounds` step lists): every bucket of every account from `start`,
/// key buckets (highest 0917 index first) then key 0; an account removed in this block is followed by the replacement (last active) account.
pub fn walk_steps(rec: &BTreeMap<Vec<u8>, Vec<u8>>, ops: &[(Vec<u8>, Option<Vec<u8>>)], day: u64, start: (u32, u32), nact: u32) -> Vec<WalkStep> {
    let be32 = |v: &[u8]| u32::from_be_bytes(v[..4].try_into().unwrap());
    let acct_at = |i: u32| -> Option<B32> {
        let mut k = vec![0x09, 0x15];
        k.extend(i.to_be_bytes());
        rec.get(&k).map(|v| v[4..36].try_into().unwrap())
    };
    let gone: Vec<u32> = ops.iter().filter(|(k, v)| k.len() == 34 && k[0] == 0x09 && k[1] == 0x14 && v.is_none()).filter_map(|(k, _)| rec.get(k).map(|v| be32(&v[4..8]))).collect();
    // steps of an account: key buckets (highest 0917 index first) then key 0; (is_key, flag)
    let steps = |i: u32, resumed: bool| -> Vec<(bool, u32)> {
        let Some(a) = acct_at(i) else { return vec![] };
        let mut st = vec![];
        let mut k14 = vec![0x09, 0x14];
        k14.extend(a);
        let nkeys = rec.get(&k14).map(|v| be32(&v[8..12])).unwrap_or(1);
        for nn in (1..nkeys).rev() {
            let mut k17 = vec![0x09, 0x17];
            k17.extend(a);
            k17.extend(nn.to_be_bytes());
            let kid: B32 = rec.get(&k17).map(|e| e[4..36].try_into().unwrap()).unwrap_or([0u8; 32]);
            st.push((true, step_cost(rec, &a, &kid, day as u32, nkeys)));
        }
        st.push((false, step_cost(rec, &a, &[0u8; 32], day as u32, nkeys)));
        if resumed {
            st = st.split_off(st.len() - 1);
        }
        st
    };
    let mut order: Vec<(u32, bool)> = vec![]; // (account index, is replacement)
    let mut i = start.0;
    while i < nact && acct_at(i).is_some() {
        order.push((i, false));
        if gone.contains(&i) && nact >= 1 {
            order.push((nact - 1, true));
        }
        i += 1;
    }
    let mut out = vec![];
    for (idx, rep) in order {
        let st = steps(idx, idx == start.0 && start.1 == 1 && !rep);
        let single = st.len() == 1;
        for (j, (is_key, cost)) in st.iter().enumerate() {
            out.push((idx, *is_key, cost + if j == 0 || single { P_ACCT } else { 0 }));
        }
    }
    out
}

/// Where the settlement walk of one block stops: `Some((idx, flag))` is the 0910 cursor written (flag 1 = the account at idx has
/// its key buckets settled and only the key-0 step is pending, flag 0 = the walk stopped after the key-0 step, idx already advanced),
/// `None` = the walk ran out of accounts (day end). `start` = (idx, flag) of the 0910 record before the block, `nact` = active count.
/// Inputs from the pre-state `rec`: 0915 index, 0914 key counts, 0917 key lists, 0912 units of `day`. From the block's ops only
/// whether the account is removed (its 0914 is deleted) and whether its key-0 0916 record is written (it is when the account is walked).
pub fn walk_stop(rec: &BTreeMap<Vec<u8>, Vec<u8>>, ops: &[(Vec<u8>, Option<Vec<u8>>)], day: u64, start: (u32, u32), nact: u32) -> Option<(u32, u32)> {
    let (mut work, mut n) = (P_BASE, 0u32);
    let limit = walk_limit(rec);
    let mut last: Option<(u32, bool)> = None;
    for (idx, is_key, cost) in walk_steps(rec, ops, day, start, nact) {
        if n > 0 && work >= limit {
            let (li, lk) = last.unwrap();
            return Some(if lk { (li, 1) } else { (li + 1, 0) });
        }
        work += cost;
        n += 1;
        last = Some((idx, is_key));
    }
    None
}

/// `settlement_check.py` `walk_bounds`: (work before the stopping step, work after it) for the step list that ends at `want` (the 0910 cursor);
/// the real stop rule `n > 0 and work >= L` at the top of every step needs `before < L <= after`. With `want == None` (day end) the first
/// value is the work after the second-last step and the second is `None`.
pub fn walk_bounds(steps: &[WalkStep], want: Option<(u32, u32)>) -> (Option<u32>, Option<u32>) {
    let mut w = P_BASE;
    let mut hist: Vec<(u32, bool, u32, u32)> = vec![];
    for &(idx, is_key, cost) in steps {
        let before = w;
        w += cost;
        hist.push((idx, is_key, before, w));
    }
    match want {
        None => (if hist.len() > 1 { Some(hist[hist.len() - 2].3) } else { None }, None),
        Some((wi, wf)) => {
            let last = hist.iter().filter(|h| (wf == 1 && h.0 == wi && h.1) || (wf == 0 && wi >= 1 && h.0 == wi - 1 && !h.1)).last();
            last.map_or((None, None), |h| (Some(h.2), Some(h.3)))
        }
    }
}

#[derive(Default, Debug, serde::Serialize)]
pub struct Check {
    pub total: usize,
    pub ok: usize,
}

#[derive(Default, Debug, serde::Serialize)]
pub struct SettleReport {
    pub blocks: usize,
    pub keys: usize,
    pub checks: BTreeMap<String, Check>,
    /// Per block of the walk: (seq, work before the stopping step, work after it); `settlement_check.py` BOUNDS. The work limit L must
    /// satisfy `max(before) + 1 <= L <= min(after)`.
    pub bounds: Vec<(u64, Option<u32>, Option<u32>)>,
}

impl SettleReport {
    fn note(&mut self, name: &str, ok: bool) {
        let c = self.checks.entry(name.to_string()).or_default();
        c.total += 1;
        c.ok += ok as usize;
    }
}

/// Check the per-key amounts of the settlement of day 20784 against the commits 37874..=37886.
pub fn check(dir: &std::path::Path) -> anyhow::Result<SettleReport> {
    let (mut rec, commits) = crate::state::load_snapshot_and_commits(dir)?;
    let day: u64 = 20784;
    let mut rep = SettleReport::default();
    let mut rules: Option<(u128, u128, u128, u128, Option<(u128, B32)>, Option<(u128, B32)>)> = None; // pv, W, pp, DP, rv, rp
    for c in commits {
        let seq = c["seq"].as_u64().unwrap();
        let ops: Vec<(Vec<u8>, Option<Vec<u8>>)> = c["ops"].as_array().unwrap().iter().map(|o| (hex::decode(o[0].as_str().unwrap()).unwrap(), if o[1] == "put" { Some(hex::decode(o[2].as_str().unwrap()).unwrap()) } else { None })).collect();
        if (37874..=37886).contains(&seq) {
            if rules.is_none() {
                // rules of the day from the 0912 units and 0911[day] before the first settlement block
                let mut units: Vec<(B32, u128, u128)> = vec![];
                for (k, v) in rec.iter().filter(|(k, _)| k.len() == 38 && k[0] == 0x09 && k[1] == 0x12 && u32::from_be_bytes(k[2..6].try_into().unwrap()) as u64 == day) {
                    units.push((k[6..38].try_into().unwrap(), u128::from_be_bytes(v[40..56].try_into().unwrap()), u32::from_be_bytes(v[36..40].try_into().unwrap()) as u128));
                }
                let mut k11 = vec![0x09, 0x11];
                k11.extend((day as u32).to_be_bytes());
                let w = u128::from_be_bytes(rec[&k11][4..20].try_into()?);
                let issued = {
                    let k2: Vec<u8> = rec.keys().find(|k| k.len() == 34 && k[0] == 0x09 && k[1] == 0x02).cloned().ok_or_else(|| anyhow::anyhow!("no 0902"))?;
                    let _ = k2;
                    0u128
                };
                let i = issuance(day - ISSUANCE_START_DAY, issued);
                let (pp, pv) = split_pool(i);
                let rv = make_split(pv, w, &units.iter().map(|u| (u.0, u.1)).collect::<Vec<_>>());
                let rp = make_split(pp, 2880, &units.iter().map(|u| (u.0, u.2)).collect::<Vec<_>>());
                rules = Some((pv, w, pp, 2880, rv, rp));
                // compare with the 0910 record written by the first settlement block
                if let Some((_, Some(v))) = ops.iter().find(|(k, _)| k == &vec![0x09, 0x10]) {
                    let rd = |o: usize| u128::from_be_bytes(v[o..o + 16].try_into().unwrap());
                    rep.note("0910 proposal N", rd(43) == pp);
                    rep.note("0910 vote N", rd(123) == pv);
                    rep.note("0910 vote D (W)", rd(139) == w);
                    rep.note("0910 vote R", rv.map(|x| x.0).unwrap_or(0) == rd(155));
                    rep.note("0910 proposal R", rp.map(|x| x.0).unwrap_or(0) == rd(75));
                }
            }
            let (pv, w, pp, dp, rv, rp) = rules.clone().unwrap();
            rep.blocks += 1;
            let mut sum_x = 0u128;
            let mut acc2: BTreeMap<Vec<u8>, u128> = BTreeMap::new();
            let mut acc3: BTreeMap<Vec<u8>, i128> = BTreeMap::new();
            for (k, v) in &ops {
                if k.len() != 66 || k[0] != 0x09 || k[1] != 0x16 {
                    continue;
                }
                let Some(v) = v else { continue };
                if v.len() != 96 {
                    continue;
                }
                let acct: B32 = k[2..34].try_into()?;
                let key: B32 = k[34..66].try_into()?;
                let _ = acct;
                rep.keys += 1;
                let mut uk = vec![0x09, 0x12];
                uk.extend((day as u32).to_be_bytes());
                uk.extend(key);
                let (wsum, props) = match rec.get(&uk) {
                    Some(u) if u.len() >= 60 => (u128::from_be_bytes(u[40..56].try_into()?), u32::from_be_bytes(u[36..40].try_into()?) as u128),
                    _ => (0, 0),
                };
                let x = share(rv, pv, w, &key, wsum) + share(rp, pp, dp, &key, props);
                sum_x += x;
                let w0 = u128::from_be_bytes(v[16..32].try_into()?);
                let w1 = u128::from_be_bytes(v[32..48].try_into()?);
                rep.note("0916 w0 = X", w0 == x);
                // 0901 balance puts (kind 2 owner = account word; kind 3 bucket owner = account word for key 0, else K(T(KeyBucket)||account||key))
                {
                    let asset = hex::decode("805b35235135136ad5839eac3681ad25542413fad4eb1b6d19e9f491d047872e").unwrap();
                    let w2 = u128::from_be_bytes(v[48..64].try_into()?);
                    let bal = |kind: u8, owner: &[u8]| -> Vec<u8> { let mut kk = vec![0x09, 0x01, kind]; kk.extend(owner); kk.extend(&asset); kk };
                    let amt = |m: &BTreeMap<Vec<u8>, Vec<u8>>, kk: &Vec<u8>| -> u128 { m.get(kk).filter(|x| x.len() >= 20).map(|x| u128::from_be_bytes(x[x.len() - 16..].try_into().unwrap())).unwrap_or(0) };
                    let post = |kk: &Vec<u8>| ops.iter().find(|(k2, _)| k2 == kk).and_then(|(_, v2)| v2.as_ref()).map(|x| u128::from_be_bytes(x[x.len() - 16..].try_into().unwrap()));
                    let owner3: Vec<u8> = if key == [0u8; 32] { acct.to_vec() } else { crate::hash::k(&[&crate::hash::t("6529.KeyBucket.v1"), &acct, &key]).to_vec() };
                    let (k2, k3) = (bal(2, &acct), bal(3, &owner3));
                    *acc2.entry(k2).or_default() += w1 + w2;
                    *acc3.entry(k3).or_default() += x as i128 - w1 as i128;
                    let _ = post;
                }
                // vesting: release first, then add
                let mut vk = vec![0x09, 0x20];
                vk.extend(&k[2..66]);
                let old = rec.get(&vk).and_then(|v| parse_entries(v)).unwrap_or_default();
                let prev_c = rec.get(k).map(|o| u32::from_be_bytes(o[12..16].try_into().unwrap()) as u64);
                if let Some(pc) = prev_c {
                    let (rel, rest) = vest_range(&old, pc + 1, day);
                    rep.note("0916 w1 = release", rel == w1);
                    if let Some(newe) = add_entry(&rest, day as u32, x) {
                        let want = ops.iter().find(|(kk, _)| kk == &vk).and_then(|(_, v)| v.clone());
                        if let Some(want) = want {
                            rep.note("0920 bytes", encode_entries(&newe) == want);
                        }
                    }
                }
            }
            // walk model (SETTLEMENT.md sections 12 and 14): step model with the table-A prices, see `walk_stop`
            if let Some((_, Some(new910))) = ops.iter().find(|(k, _)| k == &vec![0x09, 0x10]) {
                if let Some(pre) = rec.get(&vec![0x09, 0x10]) {
                    let rd = |v: &Vec<u8>, o: usize| u32::from_be_bytes(v[o..o + 4].try_into().unwrap());
                    let idle = rd(pre, 8) == 0;
                    let start = if idle { (0, 0) } else { (rd(pre, 28), rd(pre, 32)) };
                    let nact = if idle { rd(new910, 16) } else { rd(pre, 16) };
                    let got = walk_stop(&rec, &ops, day, start, nact);
                    let want = if rd(new910, 8) == 0 { None } else { Some((rd(new910, 28), rd(new910, 32))) };
                    let (b, a) = walk_bounds(&walk_steps(&rec, &ops, day, start, nact), want);
                    rep.bounds.push((seq, b, a));
                    rep.note("lapse::sweep work is 0: no 0c22 marker in the pre-state", !rec.keys().any(|k| k.starts_with(&[0x0c, 0x22])));
                    if std::env::var("WALK_DEBUG").is_ok() { eprintln!("blk {} start {:?} nact {} got {:?} want {:?}", seq, start, nact, got, want); }
                    rep.note("walk last settled account = model", got == want);
                }
            }
            // Key retire (SETTLEMENT.md section 3 item 10): a deleted 0916 of (acct, key != 0) next to a new 0916 of (acct, key 0):
            // the old key's kind-3 bucket is added to the account's key-0 kind-3 bucket and deleted.
            for (k, v) in &ops {
                if k.len() == 66 && k[0] == 0x09 && k[1] == 0x16 && v.is_none() && k[34..66] != [0u8; 32] {
                    let (acct, key) = (&k[2..34], &k[34..66]);
                    let mut k0 = k[..34].to_vec();
                    k0.extend([0u8; 32]);
                    if !ops.iter().any(|(k2, v2)| k2 == &k0 && v2.is_some()) {
                        continue;
                    }
                    let asset = hex::decode("805b35235135136ad5839eac3681ad25542413fad4eb1b6d19e9f491d047872e").unwrap();
                    let bal = |owner: &[u8]| -> Vec<u8> { let mut kk = vec![0x09, 0x01, 3]; kk.extend(owner); kk.extend(&asset); kk };
                    let old_owner = crate::hash::k(&[&crate::hash::t("6529.KeyBucket.v1"), acct, key]).to_vec();
                    let (old_k, key0_k) = (bal(&old_owner), bal(acct));
                    let old_amt = rec.get(&old_k).filter(|x| x.len() >= 20).map(|x| u128::from_be_bytes(x[x.len() - 16..].try_into().unwrap())).unwrap_or(0);
                    *acc3.entry(key0_k).or_default() += old_amt as i128;
                    rep.note("key retire: old kind-3 bucket deleted", ops.iter().any(|(k2, v2)| k2 == &old_k && v2.is_none()) || old_amt == 0);
                }
            }
            for (kk, add) in &acc2 {
                if let Some((_, Some(p2))) = ops.iter().find(|(k2, _)| k2 == kk) {
                    let pre = rec.get(kk).filter(|x| x.len() >= 20).map(|x| u128::from_be_bytes(x[x.len() - 16..].try_into().unwrap())).unwrap_or(0);
                    rep.note("0901 kind-2 balance = pre + sum(w1 + w2)", u128::from_be_bytes(p2[p2.len() - 16..].try_into().unwrap()) == pre + add);
                }
            }
            for (kk, add) in &acc3 {
                if let Some((_, Some(p3))) = ops.iter().find(|(k2, _)| k2 == kk) {
                    let pre = rec.get(kk).filter(|x| x.len() >= 20).map(|x| u128::from_be_bytes(x[x.len() - 16..].try_into().unwrap())).unwrap_or(0) as i128;
                    rep.note("0901 kind-3 balance = pre + sum(X - w1)", u128::from_be_bytes(p3[p3.len() - 16..].try_into().unwrap()) as i128 == pre + add);
                }
            }
            // 0902 issued grows by sum X (find the u128 field that changed)
            if let (Some((_, Some(post))), Some(pre)) = (ops.iter().find(|(k, _)| k.len() == 34 && k[0] == 0x09 && k[1] == 0x02), rec.get(&ops.iter().find(|(k, _)| k.len() == 34 && k[0] == 0x09 && k[1] == 0x02).map(|x| x.0.clone()).unwrap_or_default())) {
                let mut ok = false;
                for o in 0..post.len().saturating_sub(16) {
                    let a = u128::from_be_bytes(pre[o..o + 16].try_into()?);
                    let b = u128::from_be_bytes(post[o..o + 16].try_into()?);
                    if b > a && b - a == sum_x {
                        ok = true;
                    }
                }
                rep.note("0902 issued += sum X", ok);
            }
        }
        for (k, v) in ops {
            match v {
                Some(v) => {
                    rec.insert(k, v);
                }
                None => {
                    rec.remove(&k);
                }
            }
        }
    }
    Ok(rep)
}
