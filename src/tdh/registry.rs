//! Registry (S10): defaults, overrides from `params`, constraints, and the ABI-encoded hash.
use super::json::{addr, b32, inv, uint, Value};
use super::TdhError;
use crate::hash::k;
use ruint::aliases::U256;

pub const ZERO: &str = "0x0000000000000000000000000000000000000000";
pub const DEAD: &str = "0x000000000000000000000000000000000000dead";

#[derive(Debug, Clone)]
pub struct Registry {
    pub memes: String,
    pub gradients: String,
    pub nextgen: String,
    pub nextgen_collection_divisor: u64,
    pub sinks: Vec<String>,
    pub eligibility_min_age_s: u32,
    pub day_s: u32,
    pub firstgm_id: U256,
    pub firstgm_edition_adjustment: i64,
    pub firstgm_burn_tx: String,
    pub edition_floor_cap: u64,
    pub edition_floor_threshold: u64,
    pub manifold_lazy_claim: String,
    pub gradient_rate_minimum: u32,
    pub delegation: String,
    pub consolidation_use_case: U256,
    pub consolidation_collections: Vec<String>,
    pub consolidation_max_wallets: u32,
    pub consolidation_ungated_max_wallets: u32,
    pub consolidation_gate_activation_s: u64,
    pub season_bonus: u32,
    pub last_boosted_season: u32,
    pub additional_set_first: u32,
    pub additional_set_ratio: u32,
    pub genesis_ids: Vec<U256>,
    pub genesis_bonus: u32,
    pub nakamoto_ids: Vec<U256>,
    pub nakamoto_bonus: u32,
    pub gradient_bonus: u32,
    pub gradient_max_count: u32,
    pub season_starts: Vec<U256>,
}

fn u(n: u64) -> U256 {
    U256::from(n)
}

impl Default for Registry {
    fn default() -> Self {
        Registry {
            memes: "0x33fd426905f149f8376e227d0c9d3340aad17af1".into(),
            gradients: "0x0c58ef43ff3032005e472cb5709f8908acb00205".into(),
            nextgen: "0x45882f9bc325e14fbb298a1df930c43a874b83ae".into(),
            nextgen_collection_divisor: 10_000_000_000,
            sinks: vec![ZERO.into(), DEAD.into()],
            eligibility_min_age_s: 86400,
            day_s: 86400,
            firstgm_id: u(8),
            firstgm_edition_adjustment: -2588,
            firstgm_burn_tx: "0xa6c27335d3c4f87064a938e987e36525885cc3d136ebb726f4c5d374c0d2d854".into(),
            edition_floor_cap: 310,
            edition_floor_threshold: 300,
            manifold_lazy_claim: "0x26bbea7803dcac346d5f5f135b57cf2c752a02be".into(),
            gradient_rate_minimum: 100,
            delegation: "0x2202cb9c00487e7e8ef21e6d8e914b32e709f43d".into(),
            consolidation_use_case: u(999),
            consolidation_collections: vec![
                "0x33fd426905f149f8376e227d0c9d3340aad17af1".into(),
                format!("0x{}", "88".repeat(20)),
            ],
            consolidation_max_wallets: 4,
            consolidation_ungated_max_wallets: 3,
            consolidation_gate_activation_s: 1792022400,
            season_bonus: 50000,
            last_boosted_season: 20,
            additional_set_first: 50000,
            additional_set_ratio: 6529,
            genesis_ids: vec![u(1), u(2), u(3)],
            genesis_bonus: 10000,
            nakamoto_ids: vec![u(4)],
            nakamoto_bonus: 10000,
            gradient_bonus: 20000,
            gradient_max_count: 5,
            season_starts: [1u64, 48, 87, 119, 152, 181, 213, 246, 279, 311, 343, 375, 407, 439, 477, 516, 556]
                .iter()
                .map(|x| u(*x))
                .collect(),
        }
    }
}

fn list<'a>(x: &'a Value, name: &str) -> Result<&'a [Value], TdhError> {
    match x.as_arr() {
        Some(a) => Ok(a),
        None => inv(format!("{name} is not a list")),
    }
}
fn addrs(x: &Value, name: &str) -> Result<Vec<String>, TdhError> {
    list(x, name)?.iter().map(|v| addr(v, name)).collect()
}
fn u256s(x: &Value, name: &str) -> Result<Vec<U256>, TdhError> {
    list(x, name)?.iter().map(|v| uint(v, 256, name)).collect()
}
fn u32f(x: &Value, name: &str) -> Result<u32, TdhError> {
    Ok(uint(x, 32, name)?.to::<u32>())
}
fn u64f(x: &Value, name: &str) -> Result<u64, TdhError> {
    Ok(uint(x, 64, name)?.to::<u64>())
}

/// Set one named field; unknown names make the document no input.
fn set(r: &mut Registry, n: &str, v: &Value) -> Result<(), TdhError> {
    match n {
        "memes" => r.memes = addr(v, n)?,
        "gradients" => r.gradients = addr(v, n)?,
        "nextgen" => r.nextgen = addr(v, n)?,
        "nextgen_collection_divisor" => r.nextgen_collection_divisor = u64f(v, n)?,
        "sinks" => r.sinks = addrs(v, n)?,
        "eligibility_min_age_s" => r.eligibility_min_age_s = u32f(v, n)?,
        "day_s" => r.day_s = u32f(v, n)?,
        "firstgm_id" => r.firstgm_id = uint(v, 256, n)?,
        "firstgm_edition_adjustment" => {
            r.firstgm_edition_adjustment = match v {
                Value::Int(i) => match i.digits.parse::<i128>().ok().map(|m| if i.neg { -m } else { m }) {
                    Some(x) if x >= i64::MIN as i128 && x <= i64::MAX as i128 => x as i64,
                    _ => return inv(format!("{n} is not an int64")),
                },
                _ => return inv(format!("{n} is not an int64")),
            }
        }
        "firstgm_burn_tx" => r.firstgm_burn_tx = b32(v, n)?,
        "edition_floor_cap" => r.edition_floor_cap = u64f(v, n)?,
        "edition_floor_threshold" => r.edition_floor_threshold = u64f(v, n)?,
        "manifold_lazy_claim" => r.manifold_lazy_claim = addr(v, n)?,
        "gradient_rate_minimum" => r.gradient_rate_minimum = u32f(v, n)?,
        "delegation" => r.delegation = addr(v, n)?,
        "consolidation_use_case" => r.consolidation_use_case = uint(v, 256, n)?,
        "consolidation_collections" => r.consolidation_collections = addrs(v, n)?,
        "consolidation_max_wallets" => r.consolidation_max_wallets = u32f(v, n)?,
        "consolidation_ungated_max_wallets" => r.consolidation_ungated_max_wallets = u32f(v, n)?,
        "consolidation_gate_activation_s" => r.consolidation_gate_activation_s = u64f(v, n)?,
        "season_bonus" => r.season_bonus = u32f(v, n)?,
        "last_boosted_season" => r.last_boosted_season = u32f(v, n)?,
        "additional_set_first" => r.additional_set_first = u32f(v, n)?,
        "additional_set_ratio" => r.additional_set_ratio = u32f(v, n)?,
        "genesis_ids" => r.genesis_ids = u256s(v, n)?,
        "genesis_bonus" => r.genesis_bonus = u32f(v, n)?,
        "nakamoto_ids" => r.nakamoto_ids = u256s(v, n)?,
        "nakamoto_bonus" => r.nakamoto_bonus = u32f(v, n)?,
        "gradient_bonus" => r.gradient_bonus = u32f(v, n)?,
        "gradient_max_count" => r.gradient_max_count = u32f(v, n)?,
        "season_starts" => r.season_starts = u256s(v, n)?,
        _ => return Err(TdhError::NoInput(format!("params names {n:?}, which is no registry field"))),
    }
    Ok(())
}

fn ascending<T: PartialOrd>(l: &[T]) -> bool {
    l.windows(2).all(|w| w[0] < w[1])
}

/// Validated registry: defaults overridden by `params` (an object, or None for no overrides).
pub fn registry(params: Option<&Value>) -> Result<Registry, TdhError> {
    let mut reg = Registry::default();
    match params {
        None => {}
        Some(Value::Obj(m)) => {
            for (n, v) in m {
                set(&mut reg, n, v)?;
            }
        }
        Some(_) => return Err(TdhError::NoInput("params is not an object".into())),
    }
    let ss = &reg.season_starts;
    if ss.is_empty() || ss[0] != u(1) || !ascending(ss) {
        return inv("season_starts must start at 1 and strictly increase");
    }
    if !ascending(&reg.sinks) {
        return inv("sinks is not strictly ascending");
    }
    if !ascending(&reg.consolidation_collections) {
        return inv("consolidation_collections is not strictly ascending");
    }
    if !ascending(&reg.genesis_ids) {
        return inv("genesis_ids is not strictly ascending");
    }
    if !ascending(&reg.nakamoto_ids) {
        return inv("nakamoto_ids is not strictly ascending");
    }
    if !reg.sinks.iter().any(|s| s == ZERO) {
        return inv("sinks must contain ZERO");
    }
    if reg.day_s == 0 || reg.nextgen_collection_divisor == 0 {
        return inv("day_s and nextgen_collection_divisor must be positive");
    }
    if reg.additional_set_ratio >= 10000 {
        return inv("additional_set_ratio must be below 10^4");
    }
    if reg.consolidation_max_wallets < 2 || reg.consolidation_ungated_max_wallets < 2 {
        return inv("consolidation wallet maxima must be at least 2");
    }
    Ok(reg)
}

fn addr_word(a: &str) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[12..].copy_from_slice(&hex::decode(&a[2..]).unwrap());
    w
}
fn word(n: U256) -> [u8; 32] {
    n.to_be_bytes::<32>()
}
fn word_i64(n: i64) -> [u8; 32] {
    let mut w = if n < 0 { [0xffu8; 32] } else { [0u8; 32] };
    w[24..].copy_from_slice(&n.to_be_bytes());
    w
}

enum Item {
    Word([u8; 32]),
    List(Vec<[u8; 32]>),
}

/// `keccak256(abi.encode(keccak256("6529.TdhRegistry.v1"), fields...))`; lists are dynamic ABI
/// arrays (head words, then tails).
pub fn registry_hash(r: &Registry) -> [u8; 32] {
    let w = |n: u64| Item::Word(word(U256::from(n)));
    let la = |l: &[String]| Item::List(l.iter().map(|a| addr_word(a)).collect());
    let lu = |l: &[U256]| Item::List(l.iter().map(|x| word(*x)).collect());
    let items = vec![
        Item::Word(k(&[b"6529.TdhRegistry.v1"])),
        Item::Word(addr_word(&r.memes)),
        Item::Word(addr_word(&r.gradients)),
        Item::Word(addr_word(&r.nextgen)),
        w(r.nextgen_collection_divisor),
        la(&r.sinks),
        w(r.eligibility_min_age_s as u64),
        w(r.day_s as u64),
        Item::Word(word(r.firstgm_id)),
        Item::Word(word_i64(r.firstgm_edition_adjustment)),
        Item::Word(hex::decode(&r.firstgm_burn_tx[2..]).unwrap().try_into().unwrap()),
        w(r.edition_floor_cap),
        w(r.edition_floor_threshold),
        Item::Word(addr_word(&r.manifold_lazy_claim)),
        w(r.gradient_rate_minimum as u64),
        Item::Word(addr_word(&r.delegation)),
        Item::Word(word(r.consolidation_use_case)),
        la(&r.consolidation_collections),
        w(r.consolidation_max_wallets as u64),
        w(r.consolidation_ungated_max_wallets as u64),
        w(r.consolidation_gate_activation_s),
        w(r.season_bonus as u64),
        w(r.last_boosted_season as u64),
        w(r.additional_set_first as u64),
        w(r.additional_set_ratio as u64),
        lu(&r.genesis_ids),
        w(r.genesis_bonus as u64),
        lu(&r.nakamoto_ids),
        w(r.nakamoto_bonus as u64),
        w(r.gradient_bonus as u64),
        w(r.gradient_max_count as u64),
        lu(&r.season_starts),
    ];
    let hl = 32 * items.len();
    let mut head: Vec<u8> = Vec::new();
    let mut tail: Vec<u8> = Vec::new();
    for it in &items {
        match it {
            Item::Word(x) => head.extend_from_slice(x),
            Item::List(l) => {
                head.extend_from_slice(&word(U256::from(hl + tail.len())));
                tail.extend_from_slice(&word(U256::from(l.len())));
                for x in l {
                    tail.extend_from_slice(x);
                }
            }
        }
    }
    head.extend_from_slice(&tail);
    k(&[&head])
}

pub fn rule_id(r: &Registry, rule_version: &str) -> [u8; 32] {
    k(&[&k(&[b"6529.TdhRule.v1"]), &k(&[rule_version.as_bytes()]), &registry_hash(r)])
}
