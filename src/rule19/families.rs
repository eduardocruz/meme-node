//! The 307 state families of rule 19 as data (`data/rule19-state-families.json`, spec `STATE-FAMILIES-RULE19.md`).
//! 308 rows: 307 families plus the second form of 0x0113. Encoding: `stateKey = uint16 family || CE(key)`, `value = uint16 family || uint16 schema || CE(value)`.
use serde::Deserialize;
use std::collections::BTreeMap;
use std::sync::OnceLock;

pub const JSON: &str = include_str!("../../data/rule19-state-families.json");

#[derive(Debug, Clone, Deserialize)]
pub struct Family {
    pub id: u16,
    #[serde(rename = "const")]
    pub const_name: String,
    pub name: String,
    pub second_form: bool,
    /// (field, type) pairs of the key.
    pub key: Vec<(String, String)>,
    /// (field, type) pairs of the value.
    pub value: Vec<(String, String)>,
}

#[derive(Deserialize)]
struct File {
    families: Vec<Family>,
}

/// Which state tree a family lives in: ids `0x0c00..=0x0cff` are the registration tree, every other id the application tree [SRC `records.rs`, spec STATE-FAMILIES-RULE19].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tree {
    Registration,
    Application,
}

pub fn tree_of(id: u16) -> Tree {
    if id >> 8 == 0x0c { Tree::Registration } else { Tree::Application }
}

/// All 308 rows in file order.
pub fn all() -> &'static [Family] {
    static F: OnceLock<Vec<Family>> = OnceLock::new();
    F.get_or_init(|| serde_json::from_str::<File>(JSON).expect("rule19-state-families.json").families)
}

/// The primary (non second-form) row of a family id.
pub fn by_id(id: u16) -> Option<&'static Family> {
    static M: OnceLock<BTreeMap<u16, usize>> = OnceLock::new();
    let m = M.get_or_init(|| all().iter().enumerate().filter(|(_, f)| !f.second_form).map(|(i, f)| (f.id, i)).collect());
    m.get(&id).map(|i| &all()[*i])
}

/// The number of distinct family ids (307).
pub fn family_count() -> usize {
    all().iter().filter(|f| !f.second_form).count()
}

/// Ids of the families the end-of-block work reads or writes, named once (spec BLOCK-END-RULE19 section 2 and 3).
pub mod id {
    pub const QUEUE: u16 = 0x1101;
    pub const QUEUE_ITEM: u16 = 0x1102;
    pub const QUEUE_BUCKET: u16 = 0x1104;
    pub const HELD_PAYMENTS: u16 = 0x0135;
    pub const DAY_SEEDS: u16 = 0x0b15;
    pub const SEED_CURSOR: u16 = 0x0b16;
    pub const OUTBOX_ENTRY: u16 = 0x0f01;
    pub const OUTBOX_STATE: u16 = 0x0f03;
    pub const OUTBOX_REGISTER: u16 = 0x0f05;
    pub const HALT_CLOCK: u16 = 0x1243;
    pub const SWAP_LIST: u16 = 0x1804;
    pub const SWAP_LIST_AT: u16 = 0x1805;
    pub const POOL: u16 = 0x1801;
    pub const SWAP: u16 = 0x1803;
    pub const FILL_LIST: u16 = 0x172a;
    pub const PTDH_SCAN: u16 = 0x081b;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_match_the_spec() {
        assert_eq!(all().len(), 308);
        assert_eq!(family_count(), 307);
        let second: Vec<_> = all().iter().filter(|f| f.second_form).map(|f| f.id).collect();
        assert_eq!(second, vec![0x0113]);
    }

    #[test]
    fn ids_are_unique_and_named() {
        let mut seen = std::collections::BTreeSet::new();
        for f in all().iter().filter(|f| !f.second_form) {
            assert!(seen.insert(f.id), "duplicate id {:#06x}", f.id);
            assert!(!f.name.is_empty() && !f.const_name.is_empty());
        }
        assert_eq!(by_id(1).unwrap().name, "Meta");
    }

    #[test]
    fn queue_and_outbox_families_have_the_spec_layouts() {
        let q = by_id(id::QUEUE).unwrap();
        assert_eq!(q.key, vec![("queueId".to_string(), "uint8".to_string())]);
        assert_eq!(q.value.iter().map(|v| v.0.as_str()).collect::<Vec<_>>(), ["headBucket", "headSeq", "pending"]);
        let it = by_id(id::QUEUE_ITEM).unwrap();
        assert_eq!(it.key.len(), 3);
        assert_eq!(it.value.iter().map(|v| v.0.as_str()).collect::<Vec<_>>(), ["kind", "dueTime", "objectRef", "data"]);
        assert_eq!(by_id(id::QUEUE_BUCKET).unwrap().value[0].0, "count");
        assert_eq!(by_id(id::OUTBOX_STATE).unwrap().value.len(), 1);
        assert_eq!(by_id(id::OUTBOX_REGISTER).unwrap().value[0].0, "lastDeadline");
        let h = by_id(id::HELD_PAYMENTS).unwrap();
        assert_eq!(h.value[1].1, "list<HeldPayment>(max 4)");
        // DaySeeds: 32 seeds + resumeDay; SeedCursor: 4 + 52 zero bytes + u64 + u32 (spec 3.5)
        assert_eq!(by_id(id::DAY_SEEDS).unwrap().value[0].1, "list<bytes32>(max 32)");
        let c = by_id(id::SEED_CURSOR).unwrap();
        assert_eq!(c.value.iter().map(|v| v.1.as_str()).collect::<Vec<_>>(), ["uint32", "uint32", "uint64", "bytes32", "uint64", "uint64", "uint32"]);
    }

    #[test]
    fn registration_tree_is_the_0c_range() {
        assert_eq!(tree_of(0x0c15), Tree::Registration);
        assert_eq!(tree_of(0x1101), Tree::Application);
        assert!(all().iter().filter(|f| tree_of(f.id) == Tree::Registration).all(|f| f.id >> 8 == 0x0c));
    }
}
