// SPDX-License-Identifier: Apache-2.0
//! Dumps the official opWork table: for every schedule entry (rule version) and every (op code, op version) the rule set accepts,
//! `chain_tx::work::base_op_work_in` (the opWork an operation starts with). JSON lines on stdout, no keys, no state. Used to compare
//! `exec::base_op_work` with the official code in bulk by rule set (docs/TX-WORK.md).
//! Links the official `chain-tx` crate (Apache-2.0, https://github.com/6529-Collections/6529-validator, PR #34 head 83ea6f4 for rule 20) as a path dependency.
use chain_tx::schedule::{decode_schedule_file, Schedule};

fn main() {
    let p = std::env::args().nth(1).expect("usage: workdump <schedule-v1-v19.bin>");
    let net = hex::decode("f2da16732d8b1807cf341522824d9942be9c3d21def66ac1ee79610191c7dedf").unwrap();
    let net: [u8; 32] = net.try_into().unwrap();
    let entries = decode_schedule_file(&std::fs::read(p).unwrap()).expect("schedule file");
    let s = Schedule::new(entries, net);
    for i in 0..s.entries().len() {
        let rules = s.rules(i).expect("rules");
        let rv = s.entries()[i].rule_version;
        for op in 0x0100u16..=0x3fff {
            for ver in 1u16..=8 {
                if !rules.accepts_op(op, ver) {
                    continue;
                }
                let w = chain_tx::work::base_op_work_in(op, rules);
                println!("{{\"rule\":{rv},\"op\":{op},\"ver\":{ver},\"work\":{}}}", w.map_or("null".to_string(), |x| x.to_string()));
            }
        }
    }
}
