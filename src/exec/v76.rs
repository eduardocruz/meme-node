//! V76 vector tests (spec PR #156, `testdata/rule7_v76.json`): policy_hash, the 0607 / 060e / 0609 keys, the 0x60a walk and leave_list, the 060b value, the 0x608 type and TDH gate.
use super::decisions::*;
use super::polls::*;
use super::r7::th::*;
use super::r7::*;
use super::rec::*;
use super::submission::entry_value;
use super::Status;
use crate::hash::B32;
use crate::opschema::Val;

fn h32(s: &str) -> B32 { hex::decode(s).unwrap().try_into().unwrap() }
fn u(v: &serde_json::Value) -> u64 { v.as_u64().unwrap() }

#[test]
fn v76_vectors() {
    let d: serde_json::Value = serde_json::from_str(include_str!("../../testdata/rule7_v76.json")).unwrap();
    let mut seen = std::collections::BTreeMap::<String, usize>::new();
    for x in d["vectors"].as_array().unwrap() {
        let (i, e, name, kind) = (&x["input"], &x["expected"], x["name"].as_str().unwrap(), x["kind"].as_str().unwrap());
        *seen.entry(kind.into()).or_default() += 1;
        match kind {
            "r7.policy_hash" => {
                let g = |k: &str| GRef { id: h32(i[k][0].as_str().unwrap()), ver: u(&i[k][1]) as u32 };
                let v = policy_value(g("read"), g("post"), g("admin"), u(&i["height"]));
                assert_eq!((hex::encode(&v[4..]), v.len() - 4, v.len()), (e["payload"].as_str().unwrap().to_string(), u(&e["payload_len"]) as usize, u(&e["record_len"]) as usize), "{name}");
                assert_eq!(hex::encode(policy_hash(&v)), e["hash"].as_str().unwrap(), "{name}");
            }
            "r7.vote_keys" => {
                let (v, dc, en) = (h32(i["voter"].as_str().unwrap()), h32(i["decision"].as_str().unwrap()), h32(i["entry"].as_str().unwrap()));
                assert_eq!(hex::encode(vote_key(&v, &dc, &en)), e["k0607"].as_str().unwrap());
                assert_eq!(hex::encode(vote_at_key(&v, &dc, u(&i["index"]) as u32)), e["k060e"].as_str().unwrap());
                assert_eq!(hex::encode(budget_key(&dc, &v)), e["k0609"].as_str().unwrap());
                assert_eq!(hex::encode(vote_value(i["amount"].as_i64().unwrap(), u(&i["version"]), u(&i["index"]) as u32)), e["v0607"].as_str().unwrap());
                assert_eq!(hex::encode(W::rec(0x060e).raw(&en).done()), e["v060e"].as_str().unwrap());
            }
            "r7.release_walk" => release_walk(name, i, e),
            "r7.leave_list" => leave(name, i, e),
            "r7.poll_value" => {
                let tallies: Vec<u32> = i["tallies"].as_array().unwrap().iter().map(|t| u(t) as u32).collect();
                let mut p = Poll { wave: h32(i["a"].as_str().unwrap()), options_hash: h32(i["b"].as_str().unwrap()), n: u(&i["option_count"]) as u8, max_choices: u(&i["max_choices"]) as u8, close: u(&i["close_time"]), snapshot_day: u(&i["snapshot_day"]) as u32,
                    tdh_root: h32(i["root"].as_str().unwrap()), min_tdh: u(&i["min_tdh"]), only_posters: u(&i["only_posters"]) != 0, status: u(&i["status"]) as u8, voters: u(&i["counter"]) as u32, tallies, last: u(&i["last"]) as u8 };
                let v = p.enc();
                assert_eq!((hex::encode(&v), v.len() as u64), (e["value"].as_str().unwrap().to_string(), u(&e["value_len"])), "{name}");
                assert_eq!((u32::from_be_bytes(v[124..128].try_into().unwrap()) as u64, u32::from_be_bytes(v[128..132].try_into().unwrap()) as u64), (u(&e["counter"]), u(&e["tally_count"])));
                let after = if u(&i["stored_version"]) == 0 { p.voters.checked_add(1) } else { Some(p.voters) };
                assert_eq!(after.map(u64::from), e["counter_after_ballot"].as_u64(), "{name}");
                p.voters = 0;
                assert_eq!(Poll::dec(&v).map(|q| q.tallies.len()), Some(3));
            }
            "r7.ballot_type" => {
                let ts = crate::opschema::type_string(0x608, 1).unwrap();
                assert_eq!(ts, e["type_string"].as_str().unwrap());
                assert_eq!(hex::encode(crate::hash::k(&[ts.as_bytes()])), e["type_hash"].as_str().unwrap());
                assert_eq!(hex::encode(key(0x0d03, &[&(u(&i["day"]) as u32).to_be_bytes()])), e["day_key"].as_str().unwrap());
                assert_eq!(u(&i["max_work"]), u(&e["meter_limit"]));
            }
            _ => {}
        }
    }
    let n = |k: &str| seen.get(k).copied().unwrap_or(0);
    assert_eq!((n("r7.policy_hash"), n("r7.vote_keys"), n("r7.release_walk"), n("r7.leave_list"), n("r7.poll_value"), n("r7.ballot_type")), (2, 1, 4, 3, 3, 1));
}

const V: B32 = [0x66; 32];
const D: B32 = [0x77; 32];
fn entry_id(h: &str) -> B32 { h32(h) }

fn release_walk(name: &str, i: &serde_json::Value, e: &serde_json::Value) {
    let votes = i["votes"].as_array().unwrap();
    let mut st = Store::new();
    let mut dv = vec![0u8; 355];
    dv[DEC_OFF_STATUS] = u(&i["status"]) as u8;
    st.insert(key(0x0601, &[&D]), dv);
    for (n, v) in votes.iter().enumerate() {
        let id = entry_id(v["entry"].as_str().unwrap());
        let mut ev = entry_value(&D, &[1; 32], &[2; 32], &[3; 36], n as u32, 1);
        let ao = entry_off_active(&ev).unwrap();
        ev[ao] = u(&v["byte"]) as u8;
        st.insert(key(0x0603, &[&id]), ev);
        st.insert(vote_key(&V, &D, &id), vote_value(v["amount"].as_i64().unwrap(), 1, n as u32));
        st.insert(vote_at_key(&V, &D, n as u32), W::rec(0x060e).raw(&id).done());
    }
    let b = &i["budget"];
    let bud = VoterBudget { f0: u(&b["f0"]), f1: u(&b["f1"]) as u32, f2: u(&b["f2"]), f3: u(&b["f3"]) as u32, f4: u(&b["f4"]) };
    st.insert(budget_key(&D, &V), bud.enc());
    // a finished list with a leave slot: the 0612 / 060f lists with the voter in slot f3 and one more voter behind it
    let slot = bud.f3;
    if slot != u32::MAX {
        st.insert(scan_key(), scan_value((3, 20788, 1, 3, 20787)));
        st.insert(voter_at_key(slot), W::rec(0x060f).raw(&V).raw(&D).done());
    }
    let body = Val::Struct(vec![("decisionId".into(), Val::BytesN(D.to_vec())), ("voter".into(), Val::BytesN(V.to_vec()))]);
    let cap = i["max"].as_u64().unwrap_or(256);
    let mut c = ctx();
    c.max_work = u64::MAX;
    let hdr = crate::exec::check::Hdr { principal: [0xee; 32], key_id: Z32, auth_ref: None, not_before: 0 };
    let (o, ns) = crate::exec::run::apply_with(&st, c, &hdr, 0x60a, &body, &|ex, b| vote_release_cap(ex, b, cap));
    if e["result"] == "err" {
        assert!(matches!(o.status, Status::Internal(_)), "{name}: {:?}", o.status);
        return;
    }
    assert_eq!(o.status, Status::Ok, "{name}");
    let ns = ns.unwrap();
    let rem: Vec<String> = (0..u(&e["budget"]["f1"]) as u32).map(|k| hex::encode(&ns[&vote_at_key(&V, &D, k)][4..36])).collect();
    assert_eq!(rem, e["remaining"].as_array().unwrap().iter().map(|r| r.as_str().unwrap().to_string()).collect::<Vec<_>>(), "{name}");
    match e["store"].as_str().unwrap() {
        "put" => { let nb = VoterBudget::dec(&ns[&budget_key(&D, &V)]).unwrap(); assert_eq!((nb.f0, nb.f1, nb.f3), (u(&e["budget"]["f0"]), u(&e["budget"]["f1"]) as u32, u(&e["budget"]["f3"]) as u32), "{name}"); }
        _ => assert!(!ns.contains_key(&budget_key(&D, &V)), "{name}"),
    }
    // the write sequence: the vector's ops by key
    let ops: Vec<(u16, bool)> = e["ops"].as_array().unwrap().iter().map(|op| match op[0].as_str().unwrap() { "del_0607" => (0x0607, true), "put_060e" => (0x060e, false), "put_0607_index" => (0x0607, false), "del_060e" => (0x060e, true), x => panic!("{x}") }).collect();
    let got: Vec<(u16, bool)> = o.writes.iter().map(|w| (w.tag, w.removed)).filter(|(t, _)| *t == 0x0607 || *t == 0x060e).collect();
    assert_eq!(got, ops, "{name}");
    assert_eq!(o.work, 59_900 + release_walk_charge(u(&e["examined"]), u(&e["released"]), &work_words(3_700, 2_400)), "{name}");
}

fn leave(name: &str, i: &serde_json::Value, e: &serde_json::Value) {
    let rows: Vec<(B32, B32)> = i["rows"].as_array().unwrap().iter().map(|r| (h32(r[0].as_str().unwrap()), h32(r[1].as_str().unwrap()))).collect();
    let mut st = Store::new();
    for (k, (v, dc)) in rows.iter().enumerate() {
        st.insert(voter_at_key(k as u32), W::rec(0x060f).raw(v).raw(dc).done());
        st.insert(budget_key(dc, v), VoterBudget { f0: 1, f1: 1, f2: 0, f3: k as u32, f4: 0 }.enc());
    }
    let sc: Vec<u64> = i["scan"].as_array().unwrap().iter().map(u).collect();
    st.insert(scan_key(), scan_value((sc[0] as u32, sc[1] as u32, sc[2] as u8, sc[3] as u32, sc[4] as u32)));
    let mut ex = super::Exec::new(st, ctx(), 0);
    let r = leave_list(&mut ex, u(&i["slot"]) as u32);
    if e["result"] == "err" { assert!(matches!(r, Err(super::Res::Internal(_))), "{name}"); return; }
    r.unwrap();
    let want_rows: Vec<(B32, B32)> = e["rows"].as_array().unwrap().iter().map(|r| (h32(r[0].as_str().unwrap()), h32(r[1].as_str().unwrap()))).collect();
    for (k, (v, dc)) in want_rows.iter().enumerate() { assert_eq!(&ex.st[&voter_at_key(k as u32)][4..68], &[v.as_slice(), dc.as_slice()].concat()[..], "{name}"); }
    assert!(!ex.st.contains_key(&voter_at_key(want_rows.len() as u32)), "{name}");
    let es: Vec<u64> = e["scan"].as_array().unwrap().iter().map(u).collect();
    assert_eq!(scan_dec(&ex.st[&scan_key()]), Some((es[0] as u32, es[1] as u32, es[2] as u8, es[3] as u32, es[4] as u32)), "{name}");
    if let Some(mb) = e["moved_budget"].as_object() {
        let (v, dc) = (h32(mb["voter"].as_str().unwrap()), h32(mb["decision"].as_str().unwrap()));
        assert_eq!(VoterBudget::dec(&ex.st[&budget_key(&dc, &v)]).unwrap().f3 as u64, u(&mb["f3"]), "{name}");
    }
}
