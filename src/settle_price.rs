//! SettleRules price tables A and B (23 qwords at SettleRules+0xe0..0x190, read from the binary: table A 0x10454a640, in force on
//! the archived chain, selected when Rules+0x42d != 1; table B 0x10454a768) and the `pay_out` entry charge
//! (OPS-HANDLERS-4xx-9xx section 13; reference `tools/settlement.py` `price_slot`, `pay_out_entry`).
pub const TABLE_A: [u64; 23] = [12600, 18500, 14800, 22700, 29600, 33300, 3700, 7400, 500, 1500, 3700, 3700, 3700, 3700, 3700, 3700, 130, 11100, 18500, 5700, 5200, 1000, 1500];
pub const TABLE_B: [u64; 23] = [3000, 2500, 2000, 3500, 4000, 4500, 500, 1000, 500, 1500, 500, 500, 500, 500, 500, 500, 130, 1500, 2500, 1000, 500, 1000, 1500];

/// Price at SettleRules byte offset `off` (0xe0, 0xe8, ..., 0x190). `table_b` selects table B (Rules+0x42d == 1).
pub fn price_slot(table_b: bool, off: u64) -> Option<u64> {
    if off < 0xE0 || (off - 0xE0) % 8 != 0 {
        return None;
    }
    let t = if table_b { &TABLE_B } else { &TABLE_A };
    t.get(((off - 0xE0) / 8) as usize).copied()
}

/// Work charged at the entry of `chain_exec::settle::pay_out` (0x10320cbc0). `mode` = AwardDelivery mode of the receiver:
/// 1 = no 0919 record (direct credit): slot +0x148 only; 2 = a 0919 record exists (claim mode): +0x150 and +0x148.
pub fn pay_out_entry(table_b: bool, mode: u64) -> Option<u64> {
    let base = price_slot(table_b, 0x148)?;
    match mode {
        1 => Some(base),
        2 => Some(base + price_slot(table_b, 0x150)?),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn slots() {
        assert_eq!(price_slot(false, 0x148), Some(3700));
        assert_eq!(price_slot(true, 0x168), Some(1500));
        assert_eq!(pay_out_entry(false, 2), Some(7400));
        assert_eq!(price_slot(false, 0x190 + 8), None);
    }
}
