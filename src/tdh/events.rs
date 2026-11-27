//! Raw-log decoding (S3.2, S6.1): ERC-1155 / ERC-721 transfers and delegation registrations.
use super::clusters::{Event, Kind};
use super::json::inv;
use super::registry::Registry;
use super::TdhError;
use ruint::aliases::U256;

pub const TOPIC_SINGLE: &str = "0xc3d58168c5ae7397731d063d5bbf3d657854427343f4c083240f7aacaa2d0f62";
pub const TOPIC_BATCH: &str = "0x4a39dc06d4c0dbc64b70af90fd698a233a518aa5d07e595d983b8c0526c8f7fb";
pub const TOPIC_ERC721: &str = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";
pub const TOPIC_REG: &str = "0xcf23f2b40be0e08bb0a6b6d6bef575e6441f3137f93730338475a86920fd2217";
pub const TOPIC_REV: &str = "0xeb2716ae908a1e27125f13f2a948ee7b067d22f92b1fc0152355e0085d80177e";
pub const TOPIC_REGSUB: &str = "0xbd5af040fa27449f00e35a368bb558ba6b619f0da43b8f35722fe7f8de754b5f";
pub const TOPIC_REVSUB: &str = "0x3fc9853b549d505712a2e247960ed1ec823b23c592b38d4b438cc603c2c55d70";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Contract {
    Memes,
    Gradients,
    Nextgen,
}

impl Contract {
    pub fn name(self) -> &'static str {
        match self {
            Contract::Memes => "memes",
            Contract::Gradients => "gradients",
            Contract::Nextgen => "nextgen",
        }
    }
    pub fn from_name(s: &str) -> Option<Contract> {
        match s {
            "memes" => Some(Contract::Memes),
            "gradients" => Some(Contract::Gradients),
            "nextgen" => Some(Contract::Nextgen),
            _ => None,
        }
    }
    pub fn address(self, reg: &Registry) -> &str {
        match self {
            Contract::Memes => &reg.memes,
            Contract::Gradients => &reg.gradients,
            Contract::Nextgen => &reg.nextgen,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Transfer {
    pub block: u64,
    pub tx_index: u64,
    pub log_index: u64,
    pub batch_pos: u64,
    pub timestamp: u64,
    pub tx: String,
    pub contract: Contract,
    pub token: U256,
    pub from: String,
    pub to: String,
    pub amount: U256,
}

impl Transfer {
    /// The amount as u128; only valid once it is known to be below 2^64.
    pub fn amt(&self) -> u128 {
        self.amount.to::<u128>()
    }
}

#[derive(Debug, Clone)]
pub struct RawLog {
    pub address: String,
    pub topics: Vec<String>,
    pub data: Vec<u8>,
    pub block_number: u64,
    pub transaction_index: u64,
    pub log_index: u64,
    pub transaction_hash: String,
    pub removed: bool,
}

#[derive(Debug)]
pub enum Decoded {
    Transfers(Vec<Transfer>),
    Delegation(Event),
    Ignored,
}

fn topic_bytes(t: &str) -> Result<[u8; 32], TdhError> {
    let b = match t.strip_prefix("0x").and_then(|h| hex::decode(h).ok()) {
        Some(b) if b.len() == 32 => b,
        _ => return inv("topic is not 32 hex bytes"),
    };
    Ok(b.try_into().unwrap())
}

fn topic_addr(t: &str, what: &str) -> Result<String, TdhError> {
    let b = topic_bytes(t)?;
    if b[..12] != [0u8; 12] {
        return inv(format!("{what} has non-zero high bytes (malformed log)"));
    }
    Ok(format!("0x{}", hex::encode(&b[12..])))
}

fn words(data: &[u8], n: Option<usize>) -> Result<Vec<U256>, TdhError> {
    if data.len() % 32 != 0 {
        return inv("data is not whole words");
    }
    let w: Vec<U256> = data.chunks(32).map(U256::from_be_slice).collect();
    if let Some(n) = n {
        if w.len() != n {
            return inv(format!("data has {} words, expected {n}", w.len()));
        }
    }
    Ok(w)
}

fn word_addr(w: U256, what: &str) -> Result<String, TdhError> {
    if (w >> 160usize) != U256::ZERO {
        return inv(format!("{what} word has non-zero high bytes"));
    }
    Ok(format!("0x{}", hex::encode(&w.to_be_bytes::<32>()[12..])))
}

/// A log of one of the four source contracts (the caller filters address, block and `removed`).
/// Malformed logs are refused as `Invalid`; others of no interest are `Ignored`.
pub fn decode_raw_log(log: &RawLog, reg: &Registry) -> Result<Decoded, TdhError> {
    let topics = &log.topics;
    let a = &log.address;
    let data = &log.data;
    let t0 = topics.first().map(|s| s.as_str());
    let mk = |batch_pos: u64, contract: Contract, token: U256, from: &str, to: &str, amount: U256| Transfer {
        block: log.block_number,
        tx_index: log.transaction_index,
        log_index: log.log_index,
        batch_pos,
        timestamp: 0,
        tx: log.transaction_hash.clone(),
        contract,
        token,
        from: from.to_string(),
        to: to.to_string(),
        amount,
    };
    let u64max = U256::from(u64::MAX);
    if *a == reg.memes && t0 == Some(TOPIC_SINGLE) && topics.len() == 4 {
        topic_addr(&topics[1], "operator")?;
        let fr = topic_addr(&topics[2], "from")?;
        let to = topic_addr(&topics[3], "to")?;
        if data.len() != 64 {
            return inv("TransferSingle data is not 64 bytes");
        }
        let w = words(data, Some(2))?;
        if w[1] > u64max {
            return inv("amount of 2^64 or more");
        }
        return Ok(Decoded::Transfers(vec![mk(0, Contract::Memes, w[0], &fr, &to, w[1])]));
    }
    if *a == reg.memes && t0 == Some(TOPIC_BATCH) && topics.len() == 4 {
        topic_addr(&topics[1], "operator")?;
        let fr = topic_addr(&topics[2], "from")?;
        let to = topic_addr(&topics[3], "to")?;
        if data.len() < 128 || (data.len() - 128) % 64 != 0 {
            return inv("TransferBatch data length");
        }
        let n = (data.len() - 128) / 64;
        let w = words(data, None)?;
        let nn = U256::from(n);
        if w[0] != U256::from(0x40u8) || w[1] != U256::from(0x60 + 32 * n) || w[2] != nn || w[3 + n] != nn {
            return inv("TransferBatch is not canonical ABI encoding");
        }
        let (ids, vals) = (&w[3..3 + n], &w[4 + n..4 + 2 * n]);
        let mut out = Vec::new();
        for i in 0..n {
            if vals[i] > u64max {
                return inv("amount of 2^64 or more");
            }
            out.push(mk(i as u64, Contract::Memes, ids[i], &fr, &to, vals[i]));
        }
        return Ok(Decoded::Transfers(out));
    }
    if (*a == reg.gradients || *a == reg.nextgen) && t0 == Some(TOPIC_ERC721) && topics.len() == 4 {
        let fr = topic_addr(&topics[1], "from")?;
        let to = topic_addr(&topics[2], "to")?;
        if !data.is_empty() {
            return inv("ERC-721 Transfer has data");
        }
        let tid = U256::from_be_slice(&topic_bytes(&topics[3])?);
        let c = if *a == reg.gradients { Contract::Gradients } else { Contract::Nextgen };
        return Ok(Decoded::Transfers(vec![mk(0, c, tid, &fr, &to, U256::from(1u8))]));
    }
    if *a == reg.delegation
        && topics.len() == 4
        && matches!(t0, Some(TOPIC_REG | TOPIC_REV | TOPIC_REGSUB | TOPIC_REVSUB))
    {
        let w1 = topic_addr(&topics[1], "wallet")?;
        let coll = topic_addr(&topics[2], "collection")?;
        let w2 = topic_addr(&topics[3], "delegate")?;
        let (kind, use_case) = match t0.unwrap() {
            TOPIC_REG => {
                let w = words(data, Some(3))?;
                if w[1] > U256::from(1u8) {
                    return inv("allTokens is not 0 or 1");
                }
                (Kind::Register, w[0])
            }
            TOPIC_REGSUB => {
                let w = words(data, Some(4))?;
                word_addr(w[0], "from")?;
                if w[2] > U256::from(1u8) {
                    return inv("allTokens is not 0 or 1");
                }
                (Kind::Register, w[1])
            }
            TOPIC_REV => {
                let w = words(data, Some(1))?;
                (Kind::Revoke, w[0])
            }
            _ => {
                let w = words(data, Some(2))?;
                word_addr(w[0], "from")?;
                (Kind::Revoke, w[1])
            }
        };
        return Ok(Decoded::Delegation(Event {
            block: log.block_number,
            tx_index: log.transaction_index,
            log_index: log.log_index,
            kind,
            from: w1,
            to: w2,
            collection_addr: coll,
            use_case,
            timestamp: None,
        }));
    }
    Ok(Decoded::Ignored)
}
