//! Offline dump of the decoded fields of every 0x701 / 0x101 tx (docs/EXECUTOR.md 14zf): stdin `height<TAB>header_hex<TAB>body_hex`. Ids are printed as 4-byte prefixes.
use meme_node::{body::parse_body, opschema::decode_tx, tx::parse_tx};
use std::io::BufRead;
fn main() {
    for l in std::io::stdin().lock().lines() {
        let l = l.unwrap();
        let p: Vec<&str> = l.split('\t').collect();
        if p.len() < 3 { continue; }
        let Ok(b) = hex::decode(p[2]) else { continue };
        let Ok(body) = parse_body(&b) else { continue };
        for s in body.sections.iter().filter(|s| s.0 == 6) {
            for t in &s.1 {
                let Ok(x) = parse_tx(t) else { continue };
                if !matches!(x.op_type, 0x701 | 0x101) { continue; }
                match decode_tx(t) {
                    Ok(d) => {
                        let b = meme_node::exec::Body(&d.body);
                        if x.op_type == 0x701 {
                            println!("{}\t701\tnonce {}\trater {}\tmatter {} tk {} target {} cat {} value {} prior {} name {:?}", p[0], x.env.nonce, hex::encode(&x.env.principal[..4]), b.u("matter"), b.u("targetKind"), hex::encode(&b.b32("target")[..4]), hex::encode(&b.b32("category")[..4]), b.i("value"), b.u("priorVersion"), b.s("categoryName"));
                        } else {
                            println!("{}\t101\tnonce {}\tbody {:?}", p[0], x.env.nonce, d.body);
                        }
                    }
                    Err(e) => println!("{}\t{:x}\tdecode error {e:?}", p[0], x.op_type),
                }
            }
        }
    }
}
