//! Verify mode: recompute everything the spec defines and compare against real data.
//! Read-only; never writes chain data. Each check lands in the report as PASS/FAIL.
use crate::body::*;
use crate::data::*;
use crate::hash::*;
use crate::header::*;
use crate::report::Report;
use crate::{bls, tx, votes};
use serde_json::Value;
use std::collections::BTreeMap;

#[derive(Default)]
pub struct Options {
    pub bls: bool,
    /// Roster (key ids) of each UTC day, for TdhAttest items of days other than the live roster's day.
    pub day_rosters: Option<BTreeMap<u64, Vec<[u8; 32]>>>,
    /// Stored cycle records (`{"header": {...}, "cycle_root": "0x.."}`) of days that are not in the bundled list (the days of the Mac chain export);
    /// checked like the bundled ones.
    pub extra_cycles: Vec<Value>,
}

fn s<'a>(v: &'a Value, path: &[&str]) -> Option<&'a Value> {
    path.iter().try_fold(v, |a, p| a.get(*p))
}
fn sv(v: &Value, path: &[&str]) -> Option<String> {
    s(v, path).and_then(|x| x.as_str()).map(|x| x.to_lowercase())
}
fn hexcode(x: &str) -> u128 {
    u128::from_str_radix(x.trim_start_matches("0x"), 16).unwrap_or(u128::MAX)
}

pub fn verify(src: &dyn BlockSource, api: Option<&Api>, pubkeys: &BTreeMap<String, Vec<u8>>, opt: &Options) -> anyhow::Result<Report> {
    let mut r = Report::default();
    let blocks = src.blocks()?;
    // the key map maintains itself: keys of the section-4 grants of the blocks being verified (self-certifying ids) join the supplied list, which stays the fallback
    let mut merged = pubkeys.clone();
    for b in &blocks {
        if let Ok(body) = parse_body(&b.body) {
            crate::data::learn_grant_keys(&mut merged, &body);
        }
    }
    let pubkeys = &merged;

    for b in &blocks {
        let h = b.height;
        let id = |what: &str| format!("block {h} {what}");
        let hdr = match parse_header(&b.header) {
            Ok(x) => x,
            Err(e) => {
                r.add("header.parse", id("header"), false, e.to_string());
                continue;
            }
        };
        r.add("header.parse", id("header"), hdr.size == b.header.len() && hdr.network == NETWORK_ID && hdr.height == h && hdr.slot == b.slot, format!("size {} vs {}", hdr.size, b.header.len()));
        let root = block_root(&hdr);
        let page = api.and_then(|a| a.block(h));

        let body = match parse_body(&b.body) {
            Ok(x) => x,
            Err(e) => {
                r.add("body.parse", id("body"), false, e.to_string());
                continue;
            }
        };
        r.add("body.parse", id("body"), body.trailing.len() == 2 && hdr.body_len as usize == b.body.len(), format!("trailing {} body_len {} actual {}", body.trailing.len(), hdr.body_len, b.body.len()));
        match body_root(&body.sections) {
            Ok(br) => r.add("body.root", id("body root == header f9"), br == hdr.body_root, format!("got {}", hex0x(&br))),
            Err(e) => r.add("body.root", id("body root == header f9"), false, e.to_string()),
        }

        // Validator key authorizations (section 4): kind 2 grants are EIP-712 signed by the account's wallet.
        for (sid, items) in &body.sections {
            if *sid != 4 {
                continue;
            }
            for (i, it) in items.iter().enumerate() {
                let name = format!("block {h} auth item {i}");
                match crate::auth::parse_item(it) {
                    Ok(crate::auth::Item::Grant(g)) => {
                        r.add("auth.parse", &name, true, format!("grant, {} keys", g.keys.len()));
                        match crate::auth::grant_signer(&g) {
                            Ok(a) => r.add("auth.grant_sig", &name, a == g.account, format!("recovered 0x{}", hex::encode(a))),
                            Err(e) => r.add("auth.grant_sig", &name, false, e.to_string()),
                        }
                    }
                    Ok(crate::auth::Item::Rejoin(_)) => r.add("auth.parse", &name, true, "rejoin"),
                    Err(e) => r.add("auth.parse", &name, false, e.to_string()),
                }
            }
        }

        // Transactions (section 6).
        let txs: Vec<&Vec<u8>> = body.sections.iter().filter(|(sid, _)| *sid == SECTION_TXS).flat_map(|(_, it)| it).collect();
        if let Some(p) = page {
            let ptx = p["transactions"].as_array().cloned().unwrap_or_default();
            r.add("tx.count", id("tx count == API"), ptx.len() == txs.len(), format!("{} vs {}", txs.len(), ptx.len()));
            let mut res = Vec::new();
            let mut all_ok = true;
            for (t, pt) in txs.iter().zip(&ptx) {
                let name = format!("block {h} tx {}", pt["id"].as_str().unwrap_or("?"));
                match tx::tx_id(t) {
                    Ok(txid) => {
                        r.add("tx.id", &name, Some(hex0x(&txid)) == sv(pt, &["id"]), format!("got {}", hex0x(&txid)));
                        let comp = pt["computation"].as_u64().unwrap_or(0) as u128;
                        let fee_api: u128 = pt["fee"].as_str().and_then(|x| x.parse().ok()).unwrap_or(u128::MAX);
                        r.add("tx.fee", &name, tx::fee(t.len() as u128, comp) == fee_api, format!("computed {} api {}", tx::fee(t.len() as u128, comp), fee_api));
                        let from = sv(pt, &["from"]);
                        match tx::tx_sender(t) {
                            Ok(a) => r.add("tx.sender", &name, Some(a.clone()) == from, format!("recovered {a} api {from:?}")),
                            Err(e) => r.add("tx.sender", &name, false, e.to_string()),
                        }
                        let code = hexcode(pt["result"]["code"].as_str().unwrap_or("0xffff"));
                        res.push((txid, code, pt["result"]["detail"].as_u64().unwrap_or(0) as u128, fee_api, comp));
                    }
                    Err(e) => {
                        all_ok = false;
                        r.add("tx.id", &name, false, e.to_string());
                    }
                }
            }
            if all_ok {
                let rr = results_root(&res);
                r.add("results.root", id("results root == header f10"), rr == hdr.results_root, format!("got {}", hex0x(&rr)));
            }
        } else if txs.is_empty() {
            r.add("results.root", id("empty results root"), hdr.results_root == EMPTY_RESULTS_ROOT, "");
        } else {
            // No API page: structural checks only. Results root needs per-tx result codes from the API.
            for (i, t) in txs.iter().enumerate() {
                let name = format!("block {h} tx {i}");
                match tx::parse_tx(t) {
                    Ok(x) => {
                        r.add("tx.decode", &name, x.sigs_start <= t.len(), format!("op 0x{:04x}", x.op_type));
                        if !matches!(x.op, tx::Op::Transfer(_)) {
                            // Op outside the verified set: schema decode must end exactly at the signature section.
                            match crate::opschema::decode_tx(t) {
                                Ok(d) => r.add("tx.schema", &name, true, format!("{} txId {}", d.primary, hex0x(&d.tx_id))),
                                Err(e) => r.add("tx.schema", &name, false, e.to_string()),
                            }
                        }
                        if matches!(x.op, tx::Op::Transfer(_)) {
                            r.add("tx.sender", &name, tx::tx_sender(t).is_ok(), "no sender recovered");
                        }
                    }
                    Err(e) => r.add("tx.decode", &name, false, e.to_string()),
                }
            }
        }

        // Header vs API page.
        if let Some(p) = page {
            r.add("header.block_root", id("root == API root"), Some(hex0x(&root)) == sv(p, &["root"]), format!("got {}", hex0x(&root)));
            let want = [
                ("state", hdr.state_root),
                ("body", hdr.body_root),
                ("results", hdr.results_root),
            ];
            let ok = want.iter().all(|(n, v)| Some(hex0x(v)) == sv(p, &["roots", n]))
                && Some(hex0x(&hdr.parent)) == sv(p, &["parent", "root"])
                && Some(hex0x(&hdr.proposer)) == sv(p, &["proposer", "key_id"])
                && p["slot"].as_u64() == Some(hdr.slot)
                && p["rule_version"].as_u64() == Some(hdr.rule as u64)
                && p["body_bytes"].as_u64() == Some(b.body.len() as u64);
            r.add("header.fields_api", id("fields == API"), ok, "");
            let api_res = p["resources"].as_array().cloned().unwrap_or_default();
            let res_ok = api_res.len() == hdr.resources.len()
                && api_res.iter().zip(&hdr.resources).all(|(a, (kind, used, price))| {
                    a["resource"].as_u64() == Some(*kind as u64) && a["used"].as_u64() == Some(*used) && a["per_unit"].as_str().and_then(|x| x.parse::<u128>().ok()) == Some(*price)
                });
            r.add("header.resources", id("resources == API"), res_ok, "");
        }

        // Vote items: structure only (full verification needs the committee order, see MISSING 4.1).
        for (sid, items) in &body.sections {
            if *sid == SECTION_VOTES {
                for (i, it) in items.iter().enumerate() {
                    r.add("vote.format", format!("block {h} vote item {i}"), votes::parse_vote(it).is_ok(), "");
                }
            }
        }

        // TDH daily-apply item (section 2, kind 1): its fields must equal the stored cycle header, and hash to its cycle root.
        for (sid, items) in &body.sections {
            if *sid != 2 { continue }
            for it in items {
                let Some(hd) = crate::tdh_commit::daily_apply_header(it) else { continue };
                let day = hd["cycle_day"].as_u64().unwrap_or(0);
                let stored = crate::tdh_commit::BUNDLED_CYCLES.lines().filter_map(|l| serde_json::from_str::<Value>(l).ok()).chain(opt.extra_cycles.iter().cloned()).find(|v| v["header"]["cycle_day"].as_u64() == Some(day));
                let Some(st) = stored else { continue };
                let mut same = true;
                for f in ["tdh_rule_id", "cutoff_number", "cutoff_hash", "cutoff_timestamp", "wallet_root", "wallet_count", "identity_count", "total_tdh", "token_root", "token_count"] {
                    same &= hd[f] == st["header"][f];
                }
                let root = crate::tdh_commit::cycle_root(&hd).map(|x| hex0x(&x));
                r.add("tdh.daily_apply", format!("block {h} item for day {day}"), same && hd["cycle_ts"] == st["header"]["boundary"] && root.as_deref() == st["cycle_root"].as_str(), format!("root {root:?}"));
            }
        }

        // BLS: block signature and RANDAO reveal by the proposer.
        if opt.bls {
            match pubkeys.get(&hex0x(&hdr.proposer)) {
                Some(pk) => {
                    r.add("bls.block_sig", id("proposal signature"), bls::verify(pk, &proposal_msg(hdr.slot, &root), &hdr.signature), "");
                    r.add("bls.randao", id("RANDAO reveal"), bls::verify(pk, &randao_msg(hdr.slot), &hdr.randao_reveal), "");
                }
                None => r.add("bls.block_sig", id("proposal signature"), false, "proposer key not in key list"),
            }
        }
    }

    // Finality: replay of the step over the vote tallies against the stored 0c1a versions.
    {
        let rp = crate::consensus::ffg::replay_bundled();
        for (t, ok) in &rp.results {
            r.add("finality.step", format!("end of epoch {t}: justified/finalized/bits equal the stored record"), *ok, "");
        }
    }

    // TDH attestations (section 2, kind 2): aggregate BLS signature of the roster members named by the bitmap
    // (sorted-by-key_id index, least-significant bit first) over K(T("6529.TdhAttest.v1") || NETWORK_ID || U(a) || U(b)
    // || agree_root || U(f)). The roster is that of day b (the item's inclusion day): from `day_rosters`, else the live roster when it is day b.
    if opt.bls {
        let live = api.and_then(|a| a.0.get("/api/v1/chain/roster")).map(|rj| (rj["day"].as_u64().unwrap_or(0), crate::consensus::committee::roster_ids(rj)));
        for b in blocks.iter() {
            let Ok(body) = parse_body(&b.body) else { continue };
            for (sid, items) in &body.sections {
                if *sid != 2 { continue }
                for it in items {
                    if it.len() < 183 || be(&it[0..2]) != 2 { continue }
                    let (a, bb) = (be(&it[2..6]) as u64, be(&it[6..10]) as u64);
                    // signers are bits over the key-sorted roster of day b, the UTC cycle day of the inclusion slot (STATE-TRANSITION V6; a is the day attested, a == b on 343 of 347 items, a == b-1 on 4)
                    let sorted: Vec<[u8; 32]>;
                    let roster: &Vec<[u8; 32]> = match (opt.day_rosters.as_ref().and_then(|m| m.get(&bb)), &live) {
                        (Some(r), _) => {
                            let mut v = r.clone();
                            v.sort();
                            sorted = v;
                            &sorted
                        }
                        (None, Some((d, r))) if *d == bb => r,
                        _ => continue,
                    };
                    let (c, d, e, f) = (&it[10..42], &it[42..74], be(&it[74..82]) as u64, it[82]);
                    let len = be(&it[83..87]) as usize;
                    if it.len() != 87 + len + 96 { r.add("tdh.attest_sig", format!("block {} attest", b.height), false, "bad length"); continue }
                    let agree = if c.iter().all(|z| *z == 0) { [0u8; 32] } else { k(&[&t("6529.TdhAgree.v1"), c, d, &u(e)]) };
                    let dig = k(&[&t("6529.TdhAttest.v1"), &NETWORK_ID, &u(a), &u(bb), &agree, &u(f as u64)]);
                    let signers: Vec<(Vec<u8>, u16)> = (0..roster.len()).filter(|i| i / 8 < len && it[87 + i / 8] >> (i % 8) & 1 == 1).filter_map(|i| pubkeys.get(&hex0x(&roster[i])).map(|p| (p.clone(), 1u16))).collect();
                    let okk = !signers.is_empty() && bls::verify_weighted(&signers, &dig, &it[87 + len..]);
                    r.add("tdh.attest_sig", format!("block {} attest of day {a} by roster {bb}, {} signers", b.height, signers.len()), okk, "");
                }
            }
        }
    }

    // TDH cycle roots of the five real cycle records.
    let bundled: Vec<Value> = crate::tdh_commit::BUNDLED_CYCLES.lines().filter(|l| !l.trim().is_empty()).map(serde_json::from_str).collect::<Result<_, _>>()?;
    for v in bundled.iter().chain(opt.extra_cycles.iter()) {
        let day = v["header"]["cycle_day"].as_u64().unwrap_or(0);
        let got = crate::tdh_commit::cycle_root(&v["header"]).map(|x| hex0x(&x));
        r.add("tdh.cycle_root", format!("day {day}"), got.as_deref() == v["cycle_root"].as_str(), format!("got {got:?}"));
    }

    // Genesis files: hashes in genesis.hashes, and the files root stored in anchor.bin (offset 74).
    {
        let hashes = include_str!("../testdata/genesis/genesis.hashes");
        let want = |name: &str| hashes.lines().find_map(|l| l.strip_prefix(name)).map(|v| v.trim().to_lowercase());
        let files: [(&str, &[u8]); 3] = [("roster", include_bytes!("../testdata/genesis/roster")), ("schedule", include_bytes!("../testdata/genesis/genesis.json")), ("leftOut", include_bytes!("../testdata/genesis/release-schedule"))];
        for (name, bytes) in files {
            r.add("genesis.file_hash", name, want(name) == Some(hex0x(&k(&[bytes]))), "");
        }
        let anchor = unhex(include_str!("../testdata/consensus/anchor.hex").trim())?;
        let root = crate::consensus::model::genesis_files_root(&anchor);
        r.add("genesis.anchor_root", "genesisFilesRoot in anchor.bin == genesis.hashes", root.map(|x| hex0x(&x)) == want("genesisFilesRoot"), "");
        r.add("genesis.network_id", "networkId in genesis.hashes", want("networkId") == Some(hex0x(&NETWORK_ID)), "");
    }

    // Validator keys: key_id == K(T("6529.KeyId.v1") || U(4) || K(pk48)).
    r.add("key.id", format!("all {} key ids", pubkeys.len()), !pubkeys.is_empty() && pubkeys.iter().all(|(id, pk)| hex0x(&key_id(pk)) == *id), "");

    // Committee membership and vote aggregates in committee seat order (committee-trace.md).
    if let Some(api) = api {
        let mixes = crate::consensus::committee::parse_mixes(crate::consensus::committee::BUNDLED_MIXES)?;
        if let Some(rj) = api.0.get("/api/v1/chain/roster") {
            let roster = crate::consensus::committee::roster_ids(rj);
            let voters = crate::consensus::committee::voters_by_slot(api);
            for (slot, n, ok, size) in crate::consensus::committee::membership(&roster, &mixes, &voters) {
                r.add("committee.membership", format!("slot {slot}: {n} voters inside the computed committee of {size}"), ok, "");
            }
            if opt.bls {
                for b in blocks.iter() {
                    let Ok(body) = parse_body(&b.body) else { continue };
                    for (sid, items) in &body.sections {
                        if *sid != SECTION_VOTES {
                            continue;
                        }
                        for it in items {
                            let Ok(v) = votes::parse_vote(it) else { continue };
                            let Some(c) = crate::consensus::committee::committee_of(&roster, &mixes, v.slot) else { continue };
                            let ok = v.part_version == 1
                                && c.len() == v.seats.len()
                                && {
                                    let pks: Vec<(Vec<u8>, u16)> = c.iter().zip(&v.seats).filter(|(_, m)| **m != 0).filter_map(|(k, m)| pubkeys.get(&hex0x(k)).map(|p| (p.clone(), *m))).collect();
                                    pks.len() == v.seats.iter().filter(|m| **m != 0).count() && bls::verify_weighted(&pks, &votes::vote_msg(&v), &v.sig)
                                };
                            r.add("bls.vote_committee", format!("block {} vote slot {} (committee seat order)", b.height, v.slot), ok, "");
                        }
                    }
                }
            }
        }
    }
    Ok(r)
}
