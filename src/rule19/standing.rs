//! The standing-payment seed step of rule 19 (spec BLOCK-END-RULE19 section 3.5): families 0x0b15 DaySeeds and 0x0b16 SeedCursor.
//!
//! seed(day) = H("6529.StandingSeed.v1", uint day, parentMix) = keccak256(T(tag) || U(day) || mix), the mix being `RandaoState.mix` as the **parent** left it (before
//! this block's reveal). The step runs once a block, after the switch deletion and before the settle, and costs 2,000 RU per day filled.
//! The error cases (day or height going backwards, a repeated height, a seed already present) are the public source's; the spec does not list them.
use crate::hash::{B32, k, t, u};
use std::collections::BTreeMap;

pub const SEED_TAG: &str = "6529.StandingSeed.v1";
pub const RU_PER_DAY: u64 = 2_000;
/// At most this many days are filled in one block (`first = max(last + 1, D - 63)`).
pub const MAX_BACKFILL: u32 = 63;
pub const GROUP_SLOTS: u32 = 32;
/// The cursor record: u32 day, 52 zero bytes, u64 height, u32 resume (raw, no CE header).
pub const CURSOR_LEN: usize = 4 + 52 + 8 + 4;
/// The group record: u32 32, 32 x 32 bytes, u32 resume.
pub const GROUP_LEN: usize = 4 + 32 * 32 + 4;

pub fn seed(day: u32, parent_mix: &B32) -> B32 {
    k(&[&t(SEED_TAG), &u(day as u128), parent_mix])
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SeedErr {
    /// A missing RANDAO state stops the node.
    MissingRandao,
    Corrupt(&'static str),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cursor {
    pub day: u32,
    pub height: u64,
    pub resume: u32,
}

impl Cursor {
    pub fn encode(&self) -> Vec<u8> {
        [&self.day.to_be_bytes()[..], &[0u8; 52], &self.height.to_be_bytes(), &self.resume.to_be_bytes()].concat()
    }
    pub fn decode(b: &[u8]) -> Result<Self, SeedErr> {
        if b.len() != CURSOR_LEN || b[4..56].iter().any(|x| *x != 0) {
            return Err(SeedErr::Corrupt("seed cursor"));
        }
        Ok(Cursor { day: u32::from_be_bytes(b[..4].try_into().unwrap()), height: u64::from_be_bytes(b[56..64].try_into().unwrap()), resume: u32::from_be_bytes(b[64..].try_into().unwrap()) })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Group {
    pub slots: [B32; 32],
    pub resume: u32,
}

impl Group {
    pub fn empty() -> Self {
        Group { slots: [[0; 32]; 32], resume: 0 }
    }
    pub fn present(&self, i: usize) -> bool {
        self.slots[i] != [0; 32]
    }
    pub fn encode(&self) -> Vec<u8> {
        let mut v = 32u32.to_be_bytes().to_vec();
        for s in &self.slots {
            v.extend_from_slice(s);
        }
        v.extend_from_slice(&self.resume.to_be_bytes());
        v
    }
    pub fn decode(b: &[u8]) -> Result<Self, SeedErr> {
        if b.len() != GROUP_LEN || b[..4] != 32u32.to_be_bytes() {
            return Err(SeedErr::Corrupt("day seeds group"));
        }
        let mut slots = [[0u8; 32]; 32];
        for (i, s) in slots.iter_mut().enumerate() {
            s.copy_from_slice(&b[4 + 32 * i..36 + 32 * i]);
        }
        Ok(Group { slots, resume: u32::from_be_bytes(b[GROUP_LEN - 4..].try_into().unwrap()) })
    }
}

/// The two families in memory.
#[derive(Debug, Clone, Default)]
pub struct Store {
    pub cursor: Option<Cursor>,
    pub groups: BTreeMap<u32, Group>,
}

impl Store {
    pub fn seed_of(&self, day: u32) -> Option<B32> {
        self.groups.get(&(day / 32)).filter(|g| g.present((day % 32) as usize)).map(|g| g.slots[(day % 32) as usize])
    }
    pub fn resume_of(&self, day: u32) -> Option<u32> {
        self.groups.get(&(day / 32)).filter(|g| g.present((day % 32) as usize)).map(|g| g.resume)
    }
}

/// `seed_apply`: `day` is the block's TDH day, `height` the block height, `slots_per_day` 2,880, `parent_mix` the parent's RANDAO mix (`None` = no RANDAO state).
/// Returns the RU the step draws from the system budget.
pub fn seed_apply(s: &mut Store, day: u32, height: u64, slots_per_day: u64, parent_mix: Option<&B32>) -> Result<u64, SeedErr> {
    let mut resume = 0u32;
    let mut first = day;
    let mut prior = None;
    if let Some(c) = s.cursor {
        if day < c.day || height < c.height || c.resume > c.day {
            return Err(SeedErr::Corrupt("seed cursor behind the block"));
        }
        if c.day == day {
            return if s.seed_of(day).is_some() { Ok(0) } else { Err(SeedErr::Corrupt("cursor day without a seed")) };
        }
        if c.height == height {
            return Err(SeedErr::Corrupt("two seed steps at one height"));
        }
        resume = c.resume;
        if c.day + 1 < day || (height - c.height).saturating_mul(2) < slots_per_day {
            resume = day;
        }
        first = (c.day + 1).max(day.saturating_sub(MAX_BACKFILL));
        prior = Some(c.day / 32);
    }
    let mix = parent_mix.ok_or(SeedErr::MissingRandao)?;
    for g in first / GROUP_SLOTS..=day / GROUP_SLOTS {
        let group = s.groups.entry(g).or_insert_with(Group::empty);
        group.resume = resume;
        for d in first.max(g * GROUP_SLOTS)..=day.min(g * GROUP_SLOTS + 31) {
            let i = (d % GROUP_SLOTS) as usize;
            if group.present(i) {
                return Err(SeedErr::Corrupt("seed already present"));
            }
            group.slots[i] = seed(d, mix);
        }
    }
    if let Some(old) = prior {
        for g in old.saturating_sub(2)..=old {
            if g < (day / GROUP_SLOTS).saturating_sub(2) {
                s.groups.remove(&g);
            }
        }
    }
    s.cursor = Some(Cursor { day, height, resume });
    Ok((day - first + 1) as u64 * RU_PER_DAY)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SPD: u64 = 2_880;

    #[test]
    fn seed_is_the_tagged_hash_of_day_and_parent_mix() {
        let mix = [2u8; 32];
        let want = k(&[&t("6529.StandingSeed.v1"), &u(5u128), &mix]);
        assert_eq!(seed(5, &mix), want);
        assert_ne!(seed(5, &mix), seed(6, &mix));
        assert_ne!(seed(5, &mix), seed(5, &[3; 32]));
    }

    #[test]
    fn records_round_trip_and_have_the_spec_sizes() {
        let c = Cursor { day: 9, height: 77, resume: 4 };
        assert_eq!(c.encode().len(), 68);
        assert_eq!(Cursor::decode(&c.encode()).unwrap(), c);
        let mut bad = c.encode();
        bad[10] = 1;
        assert!(Cursor::decode(&bad).is_err());
        let mut g = Group::empty();
        g.slots[3] = [7; 32];
        g.resume = 12;
        assert_eq!(g.encode().len(), 1_032);
        assert_eq!(Group::decode(&g.encode()).unwrap(), g);
        assert!(Group::decode(&g.encode()[1..]).is_err());
    }

    #[test]
    fn no_randao_state_stops() {
        let mut s = Store::default();
        assert_eq!(seed_apply(&mut s, 5, 100, SPD, None), Err(SeedErr::MissingRandao));
        assert!(s.cursor.is_none() && s.groups.is_empty());
    }

    #[test]
    fn seeded_once_per_day_with_cost_resume_and_retention() {
        let mut s = Store::default();
        // first block: no cursor, first = D, cost 2,000, seed from the parent's mix
        assert_eq!(seed_apply(&mut s, 5, 100, SPD, Some(&[2; 32])), Ok(2_000));
        let first = s.seed_of(5).unwrap();
        assert_eq!(first, seed(5, &[2; 32]));
        // same day again: cost 0, the seed is kept (the mix moved on)
        assert_eq!(seed_apply(&mut s, 5, 101, SPD, Some(&[3; 32])), Ok(0));
        assert_eq!(s.seed_of(5), Some(first));
        // a day going backwards is corrupt
        assert!(seed_apply(&mut s, 4, 102, SPD, Some(&[3; 32])).is_err());
        // next day, a day later than half a day's slots: resume stays the old value (0)
        assert_eq!(seed_apply(&mut s, 6, 3_000, SPD, Some(&[3; 32])), Ok(2_000));
        assert_eq!(s.resume_of(6), Some(0));
        assert_eq!(s.seed_of(6), Some(seed(6, &[3; 32])));
        // a short day (less than half a day of slots since the cursor): resume = D
        assert_eq!(seed_apply(&mut s, 7, 3_001, SPD, Some(&[4; 32])), Ok(2_000));
        assert_eq!(s.resume_of(7), Some(7));
        // a long gap: 63 days back at most, 64 seeds at 2,000 RU
        assert_eq!(seed_apply(&mut s, 200, 9_000, SPD, Some(&[5; 32])), Ok(128_000));
        assert_eq!(s.resume_of(200), Some(200));
        assert_eq!(s.seed_of(137), Some(seed(137, &[5; 32])));
        assert_eq!(s.seed_of(136), None);
        // group 0 (days 0..31) is older than D/32 - 2 = 4 and was deleted with the cursor's group
        assert_eq!(s.seed_of(5), None);
        assert_eq!(s.cursor, Some(Cursor { day: 200, height: 9_000, resume: 200 }));
    }

    #[test]
    fn a_height_repeated_or_going_back_is_corrupt() {
        let mut s = Store::default();
        seed_apply(&mut s, 5, 100, SPD, Some(&[2; 32])).unwrap();
        assert!(seed_apply(&mut s, 6, 100, SPD, Some(&[2; 32])).is_err());
        assert!(seed_apply(&mut s, 6, 99, SPD, Some(&[2; 32])).is_err());
    }

    #[test]
    fn a_seed_that_spans_two_groups_writes_both() {
        let mut s = Store::default();
        seed_apply(&mut s, 30, 100, SPD, Some(&[2; 32])).unwrap();
        // days 31..=33 cross the group boundary at 32
        assert_eq!(seed_apply(&mut s, 33, 9_000, SPD, Some(&[3; 32])), Ok(3 * 2_000));
        assert!(s.seed_of(31).is_some() && s.seed_of(32).is_some() && s.seed_of(33).is_some());
        assert_eq!(s.groups.len(), 2);
        assert_eq!(s.resume_of(33), Some(33)); // last + 1 < day: a gap, resume = D
    }
}
