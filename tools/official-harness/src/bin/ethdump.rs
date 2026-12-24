// SPDX-License-Identifier: Apache-2.0
//! Dumps the Ethereum-input rule values (ethStart, grid, window, ages, finality and floor fractions, lines) of every schedule entry; used for data/official-eth-params.json (src/block_end/eth.rs).
use chain_tx::schedule::{decode_schedule_file, Schedule};
fn main() {
    let p = std::env::args().nth(1).unwrap();
    let net: [u8; 32] = hex::decode("f2da16732d8b1807cf341522824d9942be9c3d21def66ac1ee79610191c7dedf").unwrap().try_into().unwrap();
    let entries = decode_schedule_file(&std::fs::read(p).unwrap()).unwrap();
    let s = Schedule::new(entries, net);
    for i in 0..s.entries().len() {
        let r = s.rules(i).unwrap();
        let rv = s.entries()[i].rule_version;
        let (fnu, fde) = r.tdh_floor();
        println!("{{\"rule\":{rv},\"eth_input\":{},\"eth_lines\":{},\"bridge\":{},\"start_number\":{},\"start_hash\":\"{}\",\"start_ts\":{},\"min_age_ms\":{},\"known_until\":{},\"header_keep_ms\":{},\"frozen\":{},\"chain_id\":{},\"grid\":{},\"window\":{},\"items_max\":{},\"fin_num\":{},\"fin_den\":{},\"floor_num\":{},\"floor_den\":{},\"max_eth_lines\":{}}}",
            r.eth_input(), r.eth_lines(), r.bridge(), r.eth_start.number, hex::encode(r.eth_start.hash), r.eth_start.timestamp, r.eth_min_age_ms, r.eth_known_until, r.eth_header_keep_ms, r.eth_input_frozen, r.eth_chain_id, r.eth_grid_blocks, r.eth_attest_window, r.eth_attest_items_max(), r.finality_num, r.finality_den, fnu, fde, r.max_eth_lines);
    }
}
