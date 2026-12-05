//! Offline dump of the decoded ops of every tx (docs/EXECUTOR.md 14zg): stdin `height<TAB>header_hex<TAB>body_hex`, args: optional height range lo hi. Ids are printed as 4-byte prefixes.
use meme_node::{body::parse_body, opschema::decode_tx, tx::parse_tx};
use std::io::BufRead;
/// Shorten every `BytesN([..])` (ids, hashes) of a Debug string to its first 4 bytes in hex: nothing but prefixes is printed.
fn short(mut s: String) -> String {
    let mut out = String::new();
    while let Some(i) = s.find("BytesN([") {
        out.push_str(&s[..i]);
        let rest = &s[i + 8..];
        let j = rest.find("])").unwrap_or(rest.len());
        let head: Vec<String> = rest[..j].split(", ").take(4).filter_map(|x| x.parse::<u8>().ok()).map(|b| format!("{b:02x}")).collect();
        out.push_str(&format!("B({}..)", head.join("")));
        s = rest[(j + 2).min(rest.len())..].to_string();
    }
    out.push_str(&s);
    out
}
fn main() {
    let a: Vec<u64> = std::env::args().skip(1).filter_map(|s| s.parse().ok()).collect();
    let (lo, hi) = (a.first().copied().unwrap_or(0), a.get(1).copied().unwrap_or(u64::MAX));
    for l in std::io::stdin().lock().lines() {
        let l = l.unwrap();
        let p: Vec<&str> = l.split('\t').collect();
        if p.len() < 3 { continue; }
        let h: u64 = p[0].parse().unwrap_or(0);
        if h < lo || h > hi { continue; }
        let Ok(b) = hex::decode(p[2]) else { continue };
        let Ok(body) = parse_body(&b) else { println!("{h}\tbody parse error"); continue };
        for s in body.sections.iter().filter(|s| s.0 == 6) {
            for t in &s.1 {
                let Ok(x) = parse_tx(t) else { println!("{h}\ttx parse error"); continue };
                match decode_tx(t) {
                    Ok(d) => println!("{h}\t{:x}\tnonce {}\tprin {}\tlen {}\t{}", x.op_type, x.env.nonce, hex::encode(&x.env.principal[..4]), t.len(), short(format!("{:?}", d.body))),
                    Err(e) => println!("{h}\t{:x}\tnonce {}\tdecode error {e:?}", x.op_type, x.env.nonce),
                }
            }
        }
    }
}
