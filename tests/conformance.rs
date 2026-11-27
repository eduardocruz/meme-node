use meme_node::{data, verify};
use std::path::Path;

fn run(blocks: &str, bls: bool) -> meme_node::report::Report {
    let api = data::Api::load(Path::new("testdata/node-json.txt")).unwrap();
    let pk = data::load_pubkeys(Path::new("testdata/validator-pubkeys.txt")).unwrap();
    verify::verify(&data::DumpFile(blocks.into()), Some(&api), &pk, &verify::Options { bls }).unwrap()
}

#[test]
fn sample_blocks_all_pass() {
    let r = run("testdata/blocks-dump.txt", true);
    assert_eq!(r.failed(), 0);
    assert!(r.passed() >= 300);
}

#[test]
fn tampered_block_is_detected() {
    // Flip one byte of the first block's body and make sure verify reports failures.
    let txt = std::fs::read_to_string("testdata/blocks-dump.txt").unwrap();
    let mut v: serde_json::Value = serde_json::from_str(txt.lines().next().unwrap()).unwrap();
    let mut body = v["body"].as_str().unwrap().to_string();
    let mid = body.len() / 2;
    let c = if &body[mid..mid + 1] == "0" { "1" } else { "0" };
    body.replace_range(mid..mid + 1, c);
    v["body"] = body.into();
    let first = v.to_string();
    let dir = std::env::temp_dir().join("meme-node-tamper.txt");
    std::fs::write(&dir, first).unwrap();
    let r = run(dir.to_str().unwrap(), false);
    assert!(r.failed() > 0);
}
