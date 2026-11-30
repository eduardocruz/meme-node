//! Blocks 43511..43581 carry header rule 6. Every vote item in them must fit the committee of its slot (40..42 seats), checked with
//! the same `votes::apply_check` the light verifier uses. Needs the spec repo's `spec/data` (`MEME_DATA`, see docs/CHAIN-DATA.md); skips without it.
use flate2::read::GzDecoder;
use std::io::Read;
use std::path::PathBuf;

#[test]
fn rule6_vote_items_fit_their_committees() {
    let Some(d) = std::env::var("MEME_DATA").ok().map(PathBuf::from).filter(|p| p.join("bodies-all/bodies-43444-43581.txt.gz").exists()) else {
        eprintln!("MEME_DATA (with bodies-all/bodies-43444-43581.txt.gz) not set: skipped");
        return;
    };
    let n_of = |f: &str| -> usize {
        let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(d.join(f)).unwrap()).unwrap();
        v["keys"].as_array().unwrap().len()
    };
    let (n86, n87) = (n_of("roster-current-20786.json"), n_of("roster-current-20787.json"));
    let rn = |s: u64| Some(if s < 47520 { n86 } else { n87 });
    let mut txt = String::new();
    GzDecoder::new(std::fs::File::open(d.join("bodies-all/bodies-43444-43581.txt.gz")).unwrap()).read_to_string(&mut txt).unwrap();
    let (mut blocks, mut votes, mut sizes) = (0, 0, std::collections::BTreeSet::new());
    for l in txt.lines().filter(|l| l.starts_with('{')) {
        let v: serde_json::Value = serde_json::from_str(l).unwrap();
        let (h, slot) = (v["height"].as_u64().unwrap(), v["slot"].as_u64().unwrap());
        if h < 43511 {
            continue;
        }
        let hdr = meme_node::header::parse_header(&meme_node::hash::unhex(v["header"].as_str().unwrap()).unwrap()).unwrap();
        assert_eq!(hdr.rule, 6, "block {h}");
        let body = meme_node::body::parse_body(&meme_node::hash::unhex(v["body"].as_str().unwrap()).unwrap()).unwrap();
        let items: Vec<Vec<u8>> = body.sections.iter().filter(|s| s.0 == meme_node::body::SECTION_VOTES).flat_map(|s| s.1.clone()).collect();
        for it in &items {
            let vt = meme_node::votes::parse_vote(it).unwrap();
            sizes.insert(vt.seats.len());
        }
        votes += items.len();
        assert_eq!(meme_node::votes::apply_check(&items, slot, &rn), Ok(()), "block {h}");
        blocks += 1;
    }
    assert_eq!(blocks, 71);
    assert!(votes > 0);
    assert_eq!(sizes.into_iter().collect::<Vec<_>>(), vec![40, 41, 42]);
}
