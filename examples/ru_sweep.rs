//! Offline RU table (docs/EXECUTOR.md 14zc): reads `height<TAB>header_hex<TAB>body_hex` lines on stdin and prints, per block, the header's used RU / bytes
//! and each tx (op, version, nonce, lane, principal prefix, key type, tx length, signatures). No state is read.
use meme_node::{body::parse_body, header::parse_header, tx::parse_tx};
use std::io::BufRead;
fn main() {
    for l in std::io::stdin().lock().lines() {
        let l = l.unwrap();
        let p: Vec<&str> = l.split('\t').collect();
        if p.len() < 3 { continue; }
        let (Ok(h), Ok(b)) = (hex::decode(p[1]), hex::decode(p[2])) else { continue };
        let Ok(hd) = parse_header(&h) else { continue };
        let used = |id: u8| hd.resources.iter().find(|x| x.0 == id).map(|x| x.1).unwrap_or(0);
        let mut txs = vec![];
        if let Ok(body) = parse_body(&b) {
            for s in body.sections.iter().filter(|s| s.0 == 6) {
                for t in &s.1 {
                    match parse_tx(t) {
                        Ok(x) => {
                            let extra = match meme_node::opschema::decode_tx(t) {
                                Ok(d) if x.op_type == 0x606 => { let b = meme_node::exec::Body(&d.body); format!(":dec={}:ent={}:amt={}", hex::encode(&b.b32("decisionId")[..4]), hex::encode(&b.b32("entryId")[..4]), b.i("amount")) }
                                _ => String::new(),
                            };
                            txs.push(format!("{:x}:{}:{}:{}:{}:{}:{}:{}{extra}", x.op_type, x.op_version, x.env.nonce, x.env.nonce_lane, hex::encode(&x.env.principal[..4]), x.env.key_type, t.len(), x.signatures.len()))
                        }
                        Err(_) => txs.push("unparsed".into()),
                    }
                }
            }
        }
        println!("{}\t{}\t{}\t{}\t{}\t{}", p[0], hd.slot, hd.rule, used(2), used(1), txs.join(" "));
    }
}
