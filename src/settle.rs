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
pub fn walk_limit(_rec: &dyn crate::state_predict::View) -> u32 {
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

/// Rule version 13 (`settle::marks::MarkRead`): does key bucket `kid` of account `a` read its mark on `day`? The unit reads `KeyAttest[(day, key)]` beside the KeyDay it deletes when the day is in its range
/// (`key_unit`) and the KeyDay (`0912`) names the account; the read costs one read price (3,700).
pub fn mark_read_applies(rec: &dyn crate::state_predict::View, a: &[u8], kid: &[u8], day: u32) -> bool {
    if kid == [0u8; 32] {
        return false;
    }
    let be32 = |v: &[u8], o: usize| u32::from_be_bytes(v[o..o + 4].try_into().unwrap());
    let mut k16 = vec![0x09, 0x16];
    k16.extend(a);
    k16.extend(kid);
    let hdr = rec.get(&k16).map(|r| (be32(&r, 8), be32(&r, 12)));
    if !key_unit(hdr, day).1 {
        return false;
    }
    let mut k12 = vec![0x09, 0x12];
    k12.extend(day.to_be_bytes());
    k12.extend(kid);
    rec.get(&k12).is_some_and(|v| v.len() >= 36 && v[4..36] == *a)
}

/// `settle_bucket` pays the release (vest_range of the pre-state 0920 up to the day) + the kind-4 balance of the bucket owner; `pay_out` is charged only when non-zero.
pub fn pay_nonzero(rec: &dyn crate::state_predict::View, a: &[u8], kid: &[u8], day: u32) -> bool {
    let be32 = |v: &[u8], o: usize| u32::from_be_bytes(v[o..o + 4].try_into().unwrap());
    let mut k16 = vec![0x09, 0x16];
    k16.extend(a);
    k16.extend(kid);
    let frm = rec.get(&k16).map(|r| be32(&r, 12) as u64 + 1).unwrap_or(day as u64);
    let mut k20 = vec![0x09, 0x20];
    k20.extend(a);
    k20.extend(kid);
    let rel = rec.get(&k20).and_then(|v| parse_entries(&v)).map(|e| vest_range(&e, frm, day as u64).0).unwrap_or(0);
    let owner: Vec<u8> = if kid == [0u8; 32] { a.to_vec() } else { crate::hash::k(&[&crate::hash::t("6529.KeyBucket.v1"), a, kid]).to_vec() };
    let mut k4 = vec![0x09, 0x01, 4];
    k4.extend(owner);
    k4.extend(hex::decode("805b35235135136ad5839eac3681ad25542413fad4eb1b6d19e9f491d047872e").unwrap());
    let bal = rec.get(&k4).filter(|x| x.len() >= 20).map(|x| u128::from_be_bytes(x[x.len() - 16..].try_into().unwrap())).unwrap_or(0);
    rel + bal != 0
}

/// Work of the key-0 `daily::run_days` of an off-roster account for the span `d0..=last` (STATE-TRANSITION V35.1, [BIN]; the key-0 step has no listed days):
/// the days before `VEST_FROM` are one unflagged range (free, 1,500 once when it holds 2 or more days), the days from it one flagged range (5,700 once, + 1,500 once when 2 or more days).
pub fn run_days_key0(d0: u32, last: u32) -> u32 {
    let mut w = 0;
    let mut range = |from: u32, to: u32, flagged: bool| {
        if from > to {
            return;
        }
        if flagged {
            w += P_RANGE;
        }
        if to - from + 1 > 1 {
            w += P_MULTI;
        }
    };
    if d0 < VEST_FROM {
        range(d0, (VEST_FROM - 1).min(last), false);
    }
    range(VEST_FROM.max(d0), last, true);
    w
}

/// `+0x140` (price table A index 12): added once, for the first account of a `Walk::walk` call (V35.2).
pub const P_FIRST_CALL: u32 = 3_700;
/// `+0x128` / `+0x190`: once for a multi-day leftover of `run_days` (V35.1).
pub const P_MULTI: u32 = 1_500;
/// `SettleRules+0x34` = `Schedule::linear_from`: the first day of the flagged (vest) range, rule v3 (2026-11-18, V35.1).
pub const VEST_FROM: u32 = 20_775;
/// `+0x108`: the class price of an account whose receiver is another account (`incident_step` + `fold_own`, no `run_days`; V35.2).
pub const P_CLASS_OTHER: u32 = 33_300;
/// `pay_out` charge in claim mode (a `0919` record with mode 2): `+0x148` + `+0x150` (V35.2).
pub const P_PAY_CLAIM: u32 = 3_700 + 3_700;

/// The work of one off-roster account of `Walk::walk` (V35.2): 14,800 + 3,700 (first account of the call) + the class price (self 22,700 + `run_days` + `pay_out`; another receiver 33,300);
/// an account with nothing to settle (`c >= day`) pays only the first-step charges. Returns `(total, c, run_days, pay_out)`.
pub fn offroster_step(rec: &dyn crate::state_predict::View, a: &[u8], day: u32, first_call: bool, receiver_self: bool) -> (u32, u32, u32, u32) {
    let base = P_ACCT + if first_call { P_FIRST_CALL } else { 0 };
    let mut k16 = vec![0x09, 0x16];
    k16.extend(a);
    k16.extend([0u8; 32]);
    let c = rec.get(&k16).map(|r| u32::from_be_bytes(r[12..16].try_into().unwrap())).unwrap_or(0);
    if c >= day && c != 0 {
        return (base, c, 0, 0);
    }
    if !receiver_self {
        return (base + P_CLASS_OTHER, c, 0, 0);
    }
    let d0 = if c == 0 { day } else { c + 1 };
    let rd = run_days_key0(d0, day);
    let mut k19 = vec![0x09, 0x19];
    k19.extend(a);
    let claim = rec.get(&k19).map(|v| v.len() > 4 && v[4] == 2).unwrap_or(false);
    let pay = if pay_nonzero(rec, a, &[0u8; 32], day) { if claim { P_PAY_CLAIM } else { P_PAY } } else { 0 };
    (base + P_UNIT_DAY + rd + pay, c, rd, pay)
}

/// Work of one step (without the per-account `P_ACCT`) of account `a`, bucket `kid` (zero = key 0) on `day`, from the pre-state `rec`.
/// `nstate` = 0914 key count (1 = no key buckets).
pub fn step_cost(rec: &dyn crate::state_predict::View, a: &[u8], kid: &[u8], day: u32, nstate: u32) -> u32 {
    let be32 = |v: &[u8], o: usize| u32::from_be_bytes(v[o..o + 4].try_into().unwrap());
    let mut k16 = vec![0x09, 0x16];
    k16.extend(a);
    k16.extend(kid);
    let hdr = rec.get(&k16).map(|r| (be32(&r, 8), be32(&r, 12)));
    let pay = || pay_nonzero(rec, a, kid, day);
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
    /// The `info:` counters of `settlement_check.py` (name -> count of the true cases).
    pub info: BTreeMap<String, usize>,
    /// Per block of the walk: (seq, work before the stopping step, work after it); `settlement_check.py` BOUNDS. The work limit L must
    /// satisfy `max(before) + 1 <= L <= min(after)`.
    pub bounds: Vec<(u64, Option<u32>, Option<u32>)>,
    /// The claims ledger (`claims.py`, tool `settle`): per commit, the hex of every real op key the checks predicted exactly.
    pub claims: BTreeMap<u64, std::collections::BTreeSet<String>>,
}

impl SettleReport {
    fn note(&mut self, name: &str, ok: bool) {
        let c = self.checks.entry(name.to_string()).or_default();
        c.total += 1;
        c.ok += ok as usize;
    }
    fn info_add(&mut self, name: &str, cond: bool) {
        *self.info.entry(name.to_string()).or_default() += cond as usize;
    }
    fn claim(&mut self, t: u64, keys: &[&[u8]]) {
        let s = self.claims.entry(t).or_default();
        for k in keys {
            s.insert(hex::encode(k));
        }
    }
    /// `claims.dump("settle")` as JSON: `{"claims": {seq: [sorted hex keys]}}`.
    pub fn claims_json(&self) -> serde_json::Value {
        let m: serde_json::Map<String, serde_json::Value> = self.claims.iter().map(|(t, s)| (t.to_string(), serde_json::json!(s.iter().collect::<Vec<_>>()))).collect();
        serde_json::json!({ "claims": m })
    }
}

/// Balance asset id (0902 key suffix).
pub const ASSET: [u8; 32] = [
    0x80, 0x5b, 0x35, 0x23, 0x51, 0x35, 0x13, 0x6a, 0xd5, 0x83, 0x9e, 0xac, 0x36, 0x81, 0xad, 0x25, 0x54, 0x24, 0x13, 0xfa, 0xd4, 0xeb, 0x1b, 0x6d, 0x19, 0xe9, 0xf4, 0x91, 0xd0, 0x47, 0x87, 0x2e,
];

/// `settlement.py` `merge_entries`: union by day, A and B added, ascending; None when more than 90 entries.
pub fn merge_entries(a: &[Entry], b: &[Entry]) -> Option<Vec<Entry>> {
    let mut d: BTreeMap<u32, (u128, u128)> = BTreeMap::new();
    for &(day, x, y) in a.iter().chain(b) {
        let e = d.entry(day).or_default();
        e.0 += x;
        e.1 += y;
    }
    let out: Vec<Entry> = d.into_iter().map(|(day, (x, y))| (day, x, y)).collect();
    (out.len() <= MAX_ENTRIES).then_some(out)
}

fn u(b: &[u8]) -> u128 {
    b.iter().fold(0u128, |a, x| (a << 8) | *x as u128)
}
/// Python-style clamped slice `v[a:b]`.
fn sl(v: &[u8], a: usize, b: usize) -> &[u8] {
    let b = b.min(v.len());
    let a = a.min(b);
    &v[a..b]
}
fn cat(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}
fn bal_key(kind: u8, owner: &[u8]) -> Vec<u8> {
    cat(&[&[0x09, 0x01, kind], owner, &ASSET])
}
fn bucket_owner(a: &[u8], kid: &[u8]) -> Vec<u8> {
    if kid == [0u8; 32] {
        a.to_vec()
    } else {
        crate::hash::k(&[&crate::hash::t("6529.KeyBucket.v1"), a, kid]).to_vec()
    }
}
fn ents(v: Option<&Vec<u8>>) -> Vec<Entry> {
    v.and_then(|v| parse_entries(v)).unwrap_or_default()
}

/// Rules of one settled day (`settlement.py` `day_award_rules`).
struct DayRules {
    pv: u128,
    pp: u128,
    w: u128,
    dp: u128,
    rv: Option<(u128, B32)>,
    rp: Option<(u128, B32)>,
}

/// Port of `settlement_check.py` `main()` over blocks 37874..=37886 of the state-full export `dir`: the per-key amounts, 0916 / 0920 / 0901 /
/// 0902 / 0910 writes, account removal (0914 / 0915 / 091d-f), key retire, tombstones, 0914 key counts, the 0910 cursor flag, the walk stop
/// and the claims ledger. Check names and counts are those of the Python tool.
pub fn check(dir: &std::path::Path) -> anyhow::Result<SettleReport> {
    use anyhow::{anyhow, bail};
    use std::collections::BTreeSet;
    let (mut st, commits) = crate::state::load_snapshot_and_commits(dir)?;
    let (first, last) = (37874u64, 37886u64);
    let mut rep = SettleReport::default();
    let mut days: BTreeMap<u32, DayRules> = BTreeMap::new();
    let mut lastday: Option<u32> = None;
    let mut pending: BTreeSet<Vec<u8>> = BTreeSet::new();
    let p4 = |n: u32| n.to_be_bytes().to_vec();
    let walk_name = format!("walk (step model, prices and limit {} = 1000 bps x 20,000,000 read from the binary, nothing fitted): stop (idx, pending flag) == 0910 cursor, or end of day", SYSTEM_WORK_BPS * RU_MAX_PER_BLOCK / 10_000);
    for c in commits {
        let t = c["seq"].as_u64().ok_or_else(|| anyhow!("commit without seq"))?;
        let mut ops_v: Vec<(Vec<u8>, Option<Vec<u8>>)> = vec![];
        for o in c["ops"].as_array().ok_or_else(|| anyhow!("commit without ops"))? {
            let k = hex::decode(o[0].as_str().ok_or_else(|| anyhow!("op key"))?)?;
            let v = if o[1] == "put" { Some(hex::decode(o[2].as_str().ok_or_else(|| anyhow!("op value"))?)?) } else { None };
            ops_v.push((k, v));
        }
        let ops: BTreeMap<Vec<u8>, Option<Vec<u8>>> = ops_v.iter().cloned().collect(); // a later op on a key overrides, as the Python dict
        let inr = (first..=last).contains(&t);
        let is_put = |k: &[u8]| matches!(ops.get(k), Some(Some(_)));
        let is_del = |k: &[u8]| matches!(ops.get(k), Some(None));
        let pv_of = |k: &[u8]| -> Option<&Vec<u8>> { ops.get(k).and_then(|v| v.as_ref()) };
        let rec10: Option<Vec<u8>> = pv_of(&[0x09, 0x10]).cloned();
        let with_prefix = |m: &BTreeMap<Vec<u8>, Vec<u8>>, pre: &[u8]| -> Vec<(Vec<u8>, Vec<u8>)> { m.range(pre.to_vec()..).take_while(|(k, _)| k.starts_with(pre)).map(|(k, v)| (k.clone(), v.clone())).collect() };
        if inr {
            let dels: Vec<&Vec<u8>> = ops.iter().filter(|(k, v)| k.starts_with(&[0x09, 0x12]) && v.is_none()).map(|(k, _)| k).collect();
            for dk in dels {
                let day = u(sl(dk, 2, 6)) as u32;
                if days.contains_key(&day) {
                    continue;
                }
                let r10 = rec10.as_ref().ok_or_else(|| anyhow!("block {t}: no 0910 record to read the rules from"))?;
                let keys: Vec<(B32, u128, u128)> = with_prefix(&st, &cat(&[&[0x09, 0x12], &p4(day)]))
                    .into_iter()
                    .filter(|(k, _)| k.len() == 38)
                    .map(|(k, v)| (k[6..38].try_into().unwrap(), u(sl(&v, 40, 56)), u(sl(&v, 36, 40))))
                    .collect();
                let w = u(sl(st.get(&cat(&[&[0x09, 0x11], &p4(day)])).ok_or_else(|| anyhow!("no 0911 for day {day}"))?, 4, 20));
                let dp = u(sl(r10, 59, 75));
                let iss = u(sl(st.get(&cat(&[&[0x09, 0x02], &ASSET])).ok_or_else(|| anyhow!("no 0902"))?, 22, 38));
                let sumw: u128 = keys.iter().map(|k| k.1).sum();
                rep.info_add(&format!("info: off-roster weight W - sum(wsum) = {} (pseudo entry ff..ff of make_split)", w as i128 - sumw as i128), true);
                let i = issuance(day as u64 - ISSUANCE_START_DAY, iss);
                let (pp, pv) = split_pool(i);
                let rv = make_split(pv, w, &keys.iter().map(|k| (k.0, k.1)).collect::<Vec<_>>());
                let rp = make_split(pp, dp, &keys.iter().map(|k| (k.0, k.2)).collect::<Vec<_>>());
                let rule = |o: usize| -> Option<(u128, B32)> { Some((u(sl(r10, o + 32, o + 48)), sl(r10, o + 48, o + 80).try_into().ok()?)) };
                let (np, nv) = (u(sl(r10, 43, 59)), u(sl(r10, 123, 139)));
                rep.note("issuance I(n) = Np+Nv", i == np + nv);
                rep.note("make_split(prop) == (R,pivot) of 0910", rp == rule(43));
                rep.note("make_split(vote) == (R,pivot) of 0910", rv == rule(123));
                days.insert(day, DayRules { pv, pp, w, dp, rv, rp });
            }
        }
        // ---- per key unit ----
        let mut bal: BTreeMap<(u8, Vec<u8>), (i128, u32)> = BTreeMap::new();
        let mut pred_issued = 0u128;
        let mut units: BTreeMap<(u32, Vec<u8>), Vec<u8>> = BTreeMap::new();
        if inr {
            for (dk, v) in &ops {
                if dk.starts_with(&[0x09, 0x12]) && v.is_none() {
                    if let Some(pre) = st.get(dk) {
                        units.insert((u(sl(dk, 2, 6)) as u32, dk[6..].to_vec()), pre.clone());
                    }
                }
            }
        }
        let walked: Vec<Vec<u8>> = if inr { ops.iter().filter(|(k, v)| k.starts_with(&[0x09, 0x16]) && v.is_some()).map(|(k, _)| k.clone()).collect() } else { vec![] };
        let day_t = units.keys().map(|k| k.0).max().or(lastday);
        lastday = day_t;
        for ((d, kid), pre) in &units {
            let k16 = cat(&[&[0x09, 0x16], sl(pre, 4, 36), kid]);
            rep.note("every deleted 0912 unit has a 0916 put in the block", is_put(&k16));
            let k13 = cat(&[&[0x09, 0x13], &p4(*d), sl(pre, 56, 60)]);
            let cur13: Vec<u8> = st.get(&k13).map(|v| sl(v, 4, v.len()).to_vec()).unwrap_or_default();
            if is_put(&k16) && is_del(&k13) && cur13 == *kid {
                rep.claim(t, &[&cat(&[&[0x09, 0x12], &p4(*d), kid]), &k13]);
            }
        }
        // ---- account walk and removal of an account from the walk index ----
        if inr {
            if let (Some(r10), Some(dt)) = (rec10.as_ref(), day_t) {
                let st10 = st.get(&vec![0x09, 0x10]).ok_or_else(|| anyhow!("no 0910 in the pre-state"))?.clone();
                let pre10: &Vec<u8> = if u(sl(&st10, 16, 20)) != 0 { &st10 } else { r10 };
                let (tot, nact) = (u(sl(pre10, 12, 16)) as u32, u(sl(pre10, 16, 20)) as u32);
                let acct_at = |m: &BTreeMap<Vec<u8>, Vec<u8>>, i: u32| -> Option<Vec<u8>> { m.get(&cat(&[&[0x09, 0x15], &p4(i)])).map(|v| sl(v, 4, 36).to_vec()) };
                let gone: BTreeSet<Vec<u8>> = ops.iter().filter(|(k, v)| k.starts_with(&[0x09, 0x14]) && v.is_none()).map(|(k, _)| sl(k, 2, 34).to_vec()).collect();
                let pre_is_idle = u(sl(&st10, 16, 20)) == 0;
                let start = if !pre_is_idle { (u(sl(&st10, 28, 32)) as u32, u(sl(&st10, 32, 36)) as u32) } else { (0, 0) };
                let nact_m = if pre_is_idle { u(sl(r10, 16, 20)) as u32 } else { u(sl(&st10, 16, 20)) as u32 };
                let gone_idx: Vec<u32> = gone.iter().filter_map(|a| st.get(&cat(&[&[0x09, 0x14], a]))).map(|v| u(sl(v, 4, 8)) as u32).collect();
                let got = walk_stop(&st, &ops_v, dt as u64, start, nact_m);
                let post_end = u(sl(r10, 8, 12)) == 0;
                let want = if post_end { None } else { Some((u(sl(r10, 28, 32)) as u32, u(sl(r10, 32, 36)) as u32)) };
                let steps = walk_steps(&st, &ops_v, dt as u64, start, nact_m);
                let (b, a) = walk_bounds(&steps, want);
                rep.bounds.push((t, b, a));
                rep.note(&walk_name, got == want);
                rep.note("lapse::sweep work is 0: no 0c22 marker in the pre-state (limit = systemWorkBps x RU max, no deduction)", !st.keys().any(|k| k.starts_with(&[0x0c, 0x22])));
                // predicted 0910 record
                let dd = days.get(&dt).ok_or_else(|| anyhow!("no rules for day {dt}"))?;
                let n_gone = gone_idx.len() as u32;
                let mut new = st10.clone();
                if new.len() < 363 {
                    new.resize(363, 0);
                }
                let rec80 = |n: u128, d: u128, rule: Option<(u128, B32)>| -> Vec<u8> {
                    let mut v = n.to_be_bytes().to_vec();
                    v.extend(d.to_be_bytes());
                    v.extend(rule.map(|r| r.0).unwrap_or(d).to_be_bytes());
                    v.extend(rule.map(|r| r.1).unwrap_or([0u8; 32]));
                    v
                };
                if pre_is_idle {
                    let nacc = u(sl(st.get(&cat(&[&[0x0c, 0x17], &p4(dt)])).ok_or_else(|| anyhow!("no 0c17 for day {dt}"))?, 72, 76)) as u32;
                    new[8..12].copy_from_slice(&p4(dt));
                    for o in [16, 20, 24] {
                        new[o..o + 4].copy_from_slice(&p4(nacc));
                    }
                    new[43..123].copy_from_slice(&rec80(dd.pp, dd.dp, dd.rp));
                    new[123..203].copy_from_slice(&rec80(dd.pv, dd.w, dd.rv));
                    new[203..283].copy_from_slice(&rec80(0, dd.dp, None));
                    new[283..363].copy_from_slice(&rec80(0, dd.w, None));
                }
                for o in [12usize, 16, 20, 24] {
                    let x = (u(sl(&new, o, o + 4)) as u32).saturating_sub(n_gone);
                    new[o..o + 4].copy_from_slice(&p4(x));
                }
                match got {
                    None => {
                        new[4..8].copy_from_slice(&p4(dt));
                        new[8..12].copy_from_slice(&p4(0));
                        new[16..20].copy_from_slice(&p4(0));
                        for x in &mut new[28..363] {
                            *x = 0;
                        }
                    }
                    Some((gi, gf)) => {
                        new[28..32].copy_from_slice(&p4(gi));
                        new[32..36].copy_from_slice(&p4(gf));
                        new[36..38].copy_from_slice(&(if gf != 0 { 1024u16 } else { 0 }).to_be_bytes());
                        new[38..42].copy_from_slice(&p4(16384));
                    }
                }
                if got.is_none() && is_del(&cat(&[&[0x09, 0x11], &p4(dt)])) {
                    rep.claim(t, &[&cat(&[&[0x09, 0x11], &p4(dt)])]);
                }
                if new == *r10 {
                    rep.claim(t, &[&[0x09, 0x10]]);
                }
                // removal: swap-remove in the active region, then in the whole index
                for a in &gone {
                    let k14a = cat(&[&[0x09, 0x14], a]);
                    let i0 = u(sl(st.get(&k14a).map(|v| v.as_slice()).unwrap_or(&[]), 4, 8)) as u32;
                    let rep_a = acct_at(&st, nact.wrapping_sub(1)).ok_or_else(|| anyhow!("removal: no 0915[n_active-1]"))?;
                    let lastall = acct_at(&st, tot.wrapping_sub(1)).ok_or_else(|| anyhow!("removal: no 0915[total-1]"))?;
                    let k14r = cat(&[&[0x09, 0x14], &rep_a]);
                    let k15i = cat(&[&[0x09, 0x15], &p4(i0)]);
                    let r1a = pv_of(&k14r).map_or(false, |v| u(sl(v, 4, 8)) as u32 == i0) && pv_of(&k15i).map_or(false, |v| sl(v, 4, 36) == rep_a.as_slice());
                    rep.note("removal: 0915[i] = last active account, 0914 updated", r1a);
                    let r1 = r1a && pv_of(&k14r).map(|v| sl(v, 8, 12).to_vec()) == st.get(&k14r).map(|v| sl(v, 8, 12).to_vec()) && is_del(&k14a);
                    if r1 {
                        rep.claim(t, &[&k14r, &k15i, &k14a]);
                    }
                    let k15n = cat(&[&[0x09, 0x15], &p4(nact.wrapping_sub(1))]);
                    let k15t = cat(&[&[0x09, 0x15], &p4(tot.wrapping_sub(1))]);
                    let r2 = pv_of(&k15n).map_or(false, |v| sl(v, 4, 36) == lastall.as_slice()) && is_del(&k15t);
                    rep.note("removal: 0915[n_active-1] = last account of the index, 0915[total-1] deleted", r2);
                    if r2 {
                        rep.claim(t, &[&k15n, &k15t]);
                        if lastall != rep_a {
                            let k14l = cat(&[&[0x09, 0x14], &lastall]);
                            if let Some(v) = pv_of(&k14l) {
                                if u(sl(v, 4, 8)) as u32 == nact.wrapping_sub(1) && sl(v, 8, 12) == sl(st.get(&k14l).map(|x| x.as_slice()).unwrap_or(&[]), 8, 12) {
                                    rep.claim(t, &[&k14l]);
                                }
                            }
                        }
                    }
                    let idle = u(sl(r10, 8, 12)) == 0;
                    let c3 = (u(sl(r10, 16, 20)) as u32, u(sl(r10, 20, 24)) as u32, u(sl(r10, 24, 28)) as u32);
                    let nm1 = nact.wrapping_sub(1);
                    rep.note(
                        "removal: 0910 total-1 and active counts -1 (x3; at day end the first count is zeroed by finish)",
                        u(sl(r10, 12, 16)) as u32 == tot.wrapping_sub(1) && (c3 == (nm1, nm1, nm1) || idle && c3 == (0, nm1, nm1)),
                    );
                    let st1f = st.get(&vec![0x09, 0x1f]).ok_or_else(|| anyhow!("no 091f"))?.clone();
                    let n_off = u(sl(&st1f, 4, 8)) as u32;
                    let k1d = cat(&[&[0x09, 0x1d], &p4(n_off)]);
                    let k1e = cat(&[&[0x09, 0x1e], a]);
                    let o = pv_of(&k1d);
                    let e = pv_of(&k1e);
                    let fv = pv_of(&[0x09, 0x1f]);
                    let r3 = o.map_or(false, |v| sl(v, 4, 36) == a.as_slice()) && e.map_or(false, |v| u(sl(v, 4, 8)) as u32 == n_off + 1) && fv.map_or(false, |v| u(sl(v, 4, 8)) as u32 == n_off + 1);
                    rep.note("removal: off-roster list 091d[n]=acct, 091e[acct]=n+1, 091f.a=n+1", r3);
                    if r3 {
                        let fv = fv.unwrap();
                        let mut want_tail = p4(u(sl(&st1f, 8, 12)) as u32 + got.is_none() as u32);
                        want_tail.extend(sl(&st1f, 12, st1f.len()));
                        if sl(fv, 8, fv.len()) == want_tail.as_slice() {
                            rep.claim(t, &[&k1d, &k1e, &[0x09, 0x1f]]);
                        }
                    }
                }
            }
        }
        // key retire: 0916 + 0920 of (acct, key) deleted, entries merged into (acct, key 0)
        if inr {
            for (k16, v) in &ops {
                if !(k16.starts_with(&[0x09, 0x16]) && v.is_none()) {
                    continue;
                }
                let (acct, kid) = (sl(k16, 2, 34), sl(k16, 34, k16.len()));
                let k20 = cat(&[&[0x09, 0x20], acct, kid]);
                let z20 = cat(&[&[0x09, 0x20], acct, &[0u8; 32]]);
                let merged = merge_entries(&ents(st.get(&k20)), &ents(st.get(&z20))).ok_or_else(|| anyhow!("retire: more than 90 entries"))?;
                let z_ok = pv_of(&z20).map_or(false, |v| *v == encode_entries(&merged));
                rep.note("retire: 0920(acct,key0) == merge_entries(old, key0)", z_ok);
                rep.note("retire: old 0920 deleted", is_del(&k20));
                if z_ok {
                    rep.claim(t, &[&z20]);
                }
                if is_del(&k20) {
                    rep.claim(t, &[&k20]);
                }
                rep.claim(t, &[k16]);
                let k17: Vec<Vec<u8>> = with_prefix(&st, &cat(&[&[0x09, 0x17], acct])).into_iter().filter(|(x, v)| x.len() >= 34 && sl(v, 4, 36) == kid).map(|(x, _)| x).collect();
                if let Some(k) = k17.first() {
                    if is_del(k) {
                        rep.claim(t, &[k]);
                    }
                }
                let a14 = cat(&[&[0x09, 0x14], acct]);
                if let (Some(Some(nv)), Some(sv)) = (ops.get(&a14), st.get(&a14)) {
                    if sl(sv, 0, 8) == sl(nv, 0, 8) && u(sl(nv, 8, 12)) + 1 == u(sl(sv, 8, 12)) && sl(nv, 12, nv.len()) == sl(sv, 12, sv.len()) {
                        rep.claim(t, &[&a14]);
                    }
                }
                let kb = bal_key(3, &bucket_owner(acct, kid));
                let kz = bal_key(3, acct);
                if let Some(sb) = st.get(&kb) {
                    let tot = u(sl(sb, 4, 20)) + st.get(&kz).map_or(0, |v| u(sl(v, 4, 20)));
                    let ok3 = pv_of(&kz).map_or(false, |v3| u(sl(v3, 4, 20)) == tot) && is_del(&kb);
                    rep.note("retire: kind-3 bucket merged into key-0 bucket", ok3);
                    if ok3 {
                        rep.claim(t, &[&kz, &kb]);
                    }
                }
            }
        }
        // ---- walked keys ----
        for k16 in &walked {
            rep.keys += 1;
            let (acct, kid) = (sl(k16, 2, 34), sl(k16, 34, k16.len()));
            let day = day_t.ok_or_else(|| anyhow!("walked key without a day"))?;
            let pre = units.get(&(day, kid.to_vec()));
            let (props, wsum) = pre.map_or((0, 0), |p| (u(sl(p, 36, 40)), u(sl(p, 40, 56))));
            rep.info_add("info: walked keys without a 0912 unit today (X = 0, release only)", pre.is_none());
            if let Some(p) = pre {
                rep.note("0912 unit acct == 0916 key acct", sl(p, 4, 36) == acct);
            }
            let dd = days.get(&day).ok_or_else(|| anyhow!("no rules for day {day}"))?;
            let kidb: B32 = kid.try_into().map_err(|_| anyhow!("bad 0916 key"))?;
            let x = if pre.is_some() { share(dd.rv, dd.pv, dd.w, &kidb, wsum) + share(dd.rp, dd.pp, dd.dp, &kidb, props) } else { 0 };
            let k20 = cat(&[&[0x09, 0x20], acct, kid]);
            let pre16 = st.get(k16);
            let v16 = pv_of(k16);
            if pre16.is_none() && kid == [0u8; 32] {
                let want: Vec<u8> = [&[0x09u8, 0x16, 0x00, 0x01][..], &[0u8; 8], &p4(day - 1), &[0u8; 80]].concat();
                let okk = v16.map_or(false, |v| *v == want);
                rep.note("new key-0 0916 record == (0, 0, day-1, zeros)", okk);
                if okk {
                    rep.claim(t, &[k16]);
                }
                continue;
            }
            let frm = pre16.map_or(day as u64, |p| u(sl(p, 12, 16)) as u64 + 1);
            let (rel, es0) = vest_range(&ents(st.get(&k20)), frm, day as u64);
            let es = add_entry(&es0, day, x).ok_or_else(|| anyhow!("add_entry: more than 90 entries"))?;
            let v20 = pv_of(&k20);
            rep.note("0916 present (put)", v16.is_some());
            rep.note("0920 present (put)", v20.is_some());
            if let Some(v16) = v16 {
                rep.note("0916 w0 == X", u(sl(v16, 16, 32)) == x);
                rep.note("0916 w1 == vested release", u(sl(v16, 32, 48)) == rel);
                let k12n = cat(&[&[0x09, 0x12], &p4(day + 1), kid]);
                let nxt = (st.contains_key(&k12n) && !is_del(&k12n)) || is_put(&k12n);
                let exp = match pre16 {
                    Some(p) => (u(sl(p, 4, 8)), u(sl(p, 8, 12)).max(if nxt { day as u128 + 1 } else { 0 }), day as u128),
                    None => (1, 1, day as u128),
                };
                let hdr_ok = (u(sl(v16, 4, 8)), u(sl(v16, 8, 12)), u(sl(v16, 12, 16))) == exp;
                rep.note("0916 hdr == (a carried, b = newest unit day, c = day)", hdr_ok);
                let w2 = u(sl(v16, 48, 64));
                let k4 = bal_key(4, &bucket_owner(acct, kid));
                let w2p = st.get(&k4).map_or(0, |v| u(sl(v, 4, 20)));
                rep.note("0916 w2 == pre-state kind-4 balance of the bucket owner (paid out, then tombstoned)", w2 == w2p);
                rep.note("0916 w3,w4 == 0", u(sl(v16, 64, 96)) == 0);
                if u(sl(v16, 16, 32)) == x && u(sl(v16, 32, 48)) == rel && hdr_ok && w2 == w2p && u(sl(v16, 64, 96)) == 0 && v16.len() == 96 {
                    rep.claim(t, &[k16]);
                }
            }
            if let Some(v20) = v20 {
                rep.note("0920 entries == vest_range + add_entry", parse_entries(v20).map_or(false, |e| e == es));
                let same = *v20 == encode_entries(&es);
                rep.note("0920 bytes identical", same);
                if same {
                    rep.claim(t, &[&k20]);
                }
            }
            let k4 = bal_key(4, &bucket_owner(acct, kid));
            let w2 = st.get(&k4).map_or(0, |v| u(sl(v, 4, 20)));
            let e2 = bal.entry((2, acct.to_vec())).or_default();
            e2.0 += (rel + w2) as i128;
            e2.1 += 1;
            let e3 = bal.entry((3, bucket_owner(acct, kid))).or_default();
            e3.0 += x as i128 - rel as i128;
            e3.1 += 1;
            pred_issued += x;
        }
        for ((kind, owner), (delta, _)) in &bal {
            let k = bal_key(*kind, owner);
            let pre = st.get(&k).map_or(0, |v| u(sl(v, 4, 20)));
            let post = match ops.get(&k) {
                Some(Some(v)) => u(sl(v, 4, 20)),
                Some(None) => 0,
                None => pre,
            };
            if *kind == 2 || *delta != 0 {
                let okb = post as i128 == pre as i128 + delta;
                rep.note(&format!("kind {} balance post == pre + delta{}", kind, if *kind == 2 { " (+w2)" } else { "" }), okb);
                if okb && is_put(&k) {
                    rep.claim(t, &[&k]);
                }
            }
        }
        if inr {
            // 0901 tombstones: kind 3 and 4 of the account and of its key bucket, issued when the account is finished
            let mut cur: BTreeSet<Vec<u8>> = BTreeSet::new();
            for k16 in &walked {
                let (acct, kid) = (sl(k16, 2, 34), sl(k16, 34, k16.len()));
                for owner in [acct.to_vec(), bucket_owner(acct, kid)] {
                    cur.insert(bal_key(3, &owner));
                    cur.insert(bal_key(4, &owner));
                }
            }
            let got: BTreeSet<Vec<u8>> = ops.iter().filter(|(k, v)| k.starts_with(&[0x09, 0x01]) && v.is_none() && k.get(2).map_or(false, |b| *b != 0x0b)).map(|(k, _)| k.clone()).collect();
            for k in &got {
                rep.note("0901 del explained by tombstones of this or the previous block's walk", cur.contains(k) || pending.contains(k) || (st.contains_key(k) && k[2] == 3));
                if cur.contains(k) || pending.contains(k) {
                    rep.claim(t, &[k]);
                }
            }
            for k in &pending {
                rep.note("a tombstone left over from the previous block's last account is deleted now", got.contains(k));
            }
            // removed (retired) accounts are not finished: their kind-4 record is never tombstoned
            let gone_t: BTreeSet<Vec<u8>> = ops.iter().filter(|(k, v)| k.starts_with(&[0x09, 0x14]) && v.is_none()).map(|(k, _)| sl(k, 2, 34).to_vec()).collect();
            pending = cur.iter().filter(|k| !got.contains(*k) && !st.contains_key(*k) && !is_put(k) && !(k[2] == 4 && gone_t.contains(sl(k, 3, 35)))).cloned().collect();
            let b0: Vec<&Vec<u8>> = ops.iter().filter(|(k, v)| k.starts_with(&[0x09, 0x01, 0x0b]) && v.is_none()).map(|(k, _)| k).collect();
            rep.note("one kind-0x0b delete per block (fixed owner)", b0.len() == 1);
            if b0.len() == 1 {
                rep.claim(t, &b0.iter().map(|k| k.as_slice()).collect::<Vec<_>>());
            }
            if let Some(r10) = rec10.as_ref() {
                if u(sl(r10, 28, 32)) + u(sl(r10, 32, 36)) > 0 {
                    // 0910 cursor: pending flag = key-0 step of the account at idx still to do
                    let i = u(sl(r10, 28, 32)) as u32;
                    let flag = u(sl(r10, 32, 36));
                    let k15 = cat(&[&[0x09, 0x15], &p4(i)]);
                    let acct: Option<Vec<u8>> = match ops.get(&k15) {
                        Some(v) => v.as_ref().map(|v| sl(v, 4, 36).to_vec()),
                        None => st.get(&k15).map(|v| sl(v, 4, 36).to_vec()),
                    };
                    let keyput = acct.as_ref().map_or(false, |a| ops.iter().any(|(k, v)| k.starts_with(&[0x09, 0x16]) && sl(k, 2, 34) == a.as_slice() && ((sl(k, 34, k.len()) != [0u8; 32] && v.is_some()) || v.is_none())));
                    rep.note("0910 flag == 1 iff the account at idx had its key buckets settled in this block (key-0 step pending)", (flag == 1) == keyput);
                    rep.note("0910 pending flag is 0/1; u16 = 1024 while pending else 0 (cleared by account_done); u32 = 16384", flag <= 1 && u(sl(r10, 36, 38)) == if flag != 0 { 1024 } else { 0 } && u(sl(r10, 38, 42)) == 16384);
                }
            }
            // 0914 state = number of keys + 1 (buckets 0917[acct||n-1..1] and key 0)
            for k16 in &walked {
                let a = sl(k16, 2, 34);
                let k14 = cat(&[&[0x09, 0x14], a]);
                if sl(k16, 34, k16.len()) != [0u8; 32] && st.contains_key(&k14) && !is_del(&k14) {
                    let nk = with_prefix(&st, &cat(&[&[0x09, 0x17], a])).len() as u128;
                    let retired = ops.iter().any(|(x, v)| x.starts_with(&[0x09, 0x16]) && sl(x, 2, 34) == a && v.is_none());
                    rep.note("0914 state == number of 0917 key entries + 1 (pre-state; retire blocks excluded)", u(sl(&st[&k14], 8, 12)) == nk + 1 || retired);
                }
            }
        }
        if !bal.is_empty() {
            let k = cat(&[&[0x09, 0x02], &ASSET]);
            let v = pv_of(&k).ok_or_else(|| anyhow!("block {t}: no 0902 write"))?;
            let s = st.get(&k).ok_or_else(|| anyhow!("no 0902 in the pre-state"))?;
            let okk = u(sl(v, 22, 38)) == u(sl(s, 22, 38)) + pred_issued;
            rep.note("0902 issued += sum(X) of the settled keys", okk);
            if okk && sl(v, 0, 22) == sl(s, 0, 22) && sl(v, 38, v.len()) == sl(s, 38, s.len()) {
                rep.claim(t, &[&k]);
            }
        }
        if inr {
            rep.blocks += 1;
        }
        for (k, v) in ops_v {
            match v {
                Some(v) => {
                    st.insert(k, v);
                }
                None => {
                    st.remove(&k);
                }
            }
        }
    }
    if rep.checks.is_empty() {
        bail!("no settlement block in the commit log");
    }
    Ok(rep)
}
