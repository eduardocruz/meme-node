//! Budgeted per-block system scans that follow a TDH daily apply: the 010d identity-binding scan (`bindings::step::step`
//! 0x103215930) and the 0c16 roster scan (`roster::scan_step` 0x10325dc10). Spec STATE-TRANSITION.md V13, LAPSE.md 9.4/9.7;
//! reference `tools/binding_scan.py`. `state_predict` / `predict_sys` take the per-block pace as an input (the real 0c16 / 010d
//! puts); these functions compute it from the work budget.

/// `Prices::at(3700 (read price), 6900, 0)` of table 0: `from_reads(total, fixed, price) = fixed + (total - fixed) / 500 * price`.
pub const READ_PRICE: u64 = 3700;
pub const fn from_reads(total: u64, fixed: u64, price: u64) -> u64 {
    fixed + (total - fixed) / 500 * price
}
/// First member of a binding item (Prices+0xc0).
pub const P_C0: u64 = from_reads(2000, 0, READ_PRICE);
/// Each further member (Prices+0xc8).
pub const P_C1: u64 = from_reads(1000, 0, READ_PRICE);
/// One phase-3 principal step before the rule's own charge (Prices+0xd8).
pub const P_PH3: u64 = from_reads(1000, 0, READ_PRICE);
/// The loop continues only while the remaining budget is at least this (Prices+0xe0).
pub const P_MIN: u64 = from_reads(3000, 0, READ_PRICE);
/// Roster scan: 12,600 per account plus 7,400 per wallet.
pub const SCAN_P60: u64 = from_reads(3000, 1500, READ_PRICE);
pub const SCAN_P68: u64 = from_reads(1000, 0, READ_PRICE);
/// System work budget of a block (1000 * 20,000,000 / 10000).
pub const SYSTEM_BUDGET: u64 = 1000 * 20_000_000 / 10000;

pub const BS_TAG: [u8; 4] = [0x01, 0x0d, 0x00, 0x01];
pub const BS_LEN: usize = 165;

/// Work of one phase-1/2 item with `members` entries (0 = no work).
pub fn items_cost(members: u64) -> u64 {
    if members == 0 { 0 } else { P_C0 + P_C1 * (members - 1) }
}

/// 010d BindingScan record: `010d0001 | u32 passDay | u8 phase | u64 step | u32 doneDay | 4 x (b32 root, u32 count)` (165 bytes).
#[derive(Clone, Debug, PartialEq)]
pub struct BindingScan {
    pub day: u32,
    pub phase: u8,
    pub step: u64,
    pub done: u32,
    pub pairs: [([u8; 32], u32); 4],
}

impl BindingScan {
    pub fn decode(v: &[u8]) -> Option<BindingScan> {
        if v.len() != BS_LEN || v[..4] != BS_TAG {
            return None;
        }
        let mut pairs = [([0u8; 32], 0u32); 4];
        for (i, p) in pairs.iter_mut().enumerate() {
            p.0.copy_from_slice(&v[21 + 36 * i..53 + 36 * i]);
            p.1 = u32::from_be_bytes(v[53 + 36 * i..57 + 36 * i].try_into().ok()?);
        }
        Some(BindingScan {
            day: u32::from_be_bytes(v[4..8].try_into().ok()?),
            phase: v[8],
            step: u64::from_be_bytes(v[9..17].try_into().ok()?),
            done: u32::from_be_bytes(v[17..21].try_into().ok()?),
            pairs,
        })
    }
    pub fn encode(&self) -> Vec<u8> {
        let mut o = BS_TAG.to_vec();
        o.extend(self.day.to_be_bytes());
        o.push(self.phase);
        o.extend(self.step.to_be_bytes());
        o.extend(self.done.to_be_bytes());
        for (r, c) in &self.pairs {
            o.extend(r);
            o.extend(c.to_be_bytes());
        }
        o
    }
    fn end_pass(&mut self, done: u32) {
        *self = BindingScan { day: 0, phase: 0, step: 0, done, pairs: [([0; 32], 0); 4] };
    }
}

/// One `bindings::step::step` call (= one block). `applied` = the 0001 meta day, `budget` = system work left after the earlier
/// system steps, `lists_of(day)` = the four (root, count) pairs of the day's kind-1 item, `members(day, step)` = length of
/// `Day::members` of item `step`. Returns the new record, the work spent and the number of items processed.
/// Loop of 0x103215a25..0x103217838: an iteration that did no item work repeats at once; after an item iteration the loop
/// repeats only while `max(0, budget - spent) >= 22,200`; the first iteration is unconditional.
pub fn bs_call(
    s: BindingScan,
    applied: u32,
    budget: u64,
    lists_of: impl Fn(u32) -> [([u8; 32], u32); 4],
    members: impl Fn(u32, u64) -> u64,
    numbers_next: u64,
) -> (BindingScan, u64, u64) {
    bs_call_log(s, applied, budget, lists_of, members, numbers_next, &mut Vec::new())
}

/// `bs_call` that also records every item iteration as `(phase, item index)` (the `scan.trace` conformance kind).
pub fn bs_call_log(
    mut s: BindingScan,
    applied: u32,
    budget: u64,
    lists_of: impl Fn(u32) -> [([u8; 32], u32); 4],
    members: impl Fn(u32, u64) -> u64,
    numbers_next: u64,
    log: &mut Vec<(u8, u64)>,
) -> (BindingScan, u64, u64) {
    let (mut spent, mut items) = (0u64, 0u64);
    for _ in 0..100_000 {
        let mut did = false;
        if s.day == 0 {
            // idle: start the pass of day doneDay+1 (one day per pass)
            let nxt = s.done.wrapping_add(1);
            if s.done == 0xFFFF_FFFF || nxt > applied {
                break;
            }
            s.day = nxt;
            s.phase = 1;
            s.step = 0;
            s.pairs = lists_of(nxt);
        } else if s.phase == 1 || s.phase == 2 {
            if s.step < s.pairs[1].1 as u64 {
                // step < count of the SECOND pair
                spent += items_cost(members(s.day, s.step));
                log.push((s.phase, s.step));
                items += 1;
                s.step += 1;
                did = true;
            } else if s.phase == 1 {
                s.phase = 2;
                s.step = 0;
            } else if s.day % 7 == 0 {
                s.phase = 3;
                s.step = 1;
            } else {
                let d = s.day;
                s.end_pass(d);
            }
        } else if s.phase == 3 {
            if s.step < numbers_next {
                spent += P_PH3; // plus the `bindings::rule::run` charge (not modelled)
                log.push((s.phase, s.step));
                items += 1;
                s.step += 1;
                did = true;
            } else {
                let d = s.day;
                s.end_pass(d);
            }
        }
        if did && budget.saturating_sub(spent) < P_MIN {
            break;
        }
    }
    (s, spent, items)
}

/// Accounts handled by one `roster::scan_step` call: stop before a candidate when it is not the first and `spent + cost > budget`.
pub fn scan_n(remaining: u64, budget: u64, wallets: u64) -> u64 {
    let c = SCAN_P60 + SCAN_P68 * wallets;
    let (mut n, mut spent) = (0u64, 0u64);
    while n < remaining {
        if n > 0 && spent + c > budget {
            break;
        }
        n += 1;
        spent += c;
    }
    n
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn prices() {
        assert_eq!((P_C0, P_C1, P_PH3, P_MIN, SCAN_P60, SCAN_P68), (14800, 7400, 7400, 22200, 12600, 7400));
        assert_eq!(SYSTEM_BUDGET, 2_000_000);
    }
    #[test]
    fn pace() {
        assert_eq!(scan_n(5, 0, 1), 1);
        assert_eq!(scan_n(291, 346_100, 1), 17);
        assert_eq!(scan_n(274, SYSTEM_BUDGET, 1), 100);
    }
}
