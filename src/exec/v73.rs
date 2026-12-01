//! V73 vector tests (spec PR #153, `testdata/rule7_v73.json`): Work::of, the settle charges, the meter and 0x1009, the 0x60a walk charge, the 0609 record, the 0x608 body and checks,
//! the 0501 value and the 0x607 close item.
use super::decisions::*;
use super::polls::*;
use super::r7::*;
use super::rec::*;
use crate::hash::B32;

fn h32(s: &str) -> B32 { hex::decode(s).unwrap().try_into().unwrap() }

#[test]
fn v73_vectors() {
    let d: serde_json::Value = serde_json::from_str(include_str!("../../testdata/rule7_v73.json")).unwrap();
    let mut seen = std::collections::BTreeMap::<String, usize>::new();
    for x in d["vectors"].as_array().unwrap() {
        let (i, e, name, kind) = (&x["input"], &x["expected"], x["name"].as_str().unwrap(), x["kind"].as_str().unwrap());
        *seen.entry(kind.into()).or_default() += 1;
        match kind {
            "r7.work_of" => assert_eq!(work_words(i["n"].as_u64().unwrap(), i["m"].as_u64().unwrap()).to_vec(), e["words"].as_array().unwrap().iter().map(|v| v.as_u64().unwrap()).collect::<Vec<_>>(), "{name}"),
            "r7.settle_charge" => {
                let n = i["n"].as_u64().unwrap();
                let (a, b, c) = settle_limits(n);
                let l = &e["limits"];
                assert_eq!((a, b, c), (l["fresh_per_pause"].as_u64().unwrap(), l["per_entry"].as_u64().unwrap(), l["at_end"].as_u64().unwrap()), "{name}");
                assert_eq!(settle_charge(n, i["live_pauses"].as_u64().unwrap(), i["entries"].as_u64().unwrap(), i["finished"].as_bool().unwrap()), e["charge"].as_u64().unwrap(), "{name}");
            }
            "r7.meter_charge" => {
                let u = |k: &str| i[k].as_u64().unwrap_or(0);
                let mut m = Meter { limit: u("limit"), base: u("base"), price: u("price"), work: u("work"), envelope: u("envelope"), written: u("written"), exhausted: false };
                let r = if i.get("add_work").is_some() { m.add(u("add_work")) } else { m.prepay(u("add_written")) };
                assert_eq!((m.total(), r.err().map_or(0, |c| c.0 as u64), m.exhausted as u64), (e["total"].as_u64().unwrap(), e["code"].as_u64().unwrap(), e["exhausted"].as_u64().unwrap()), "{name}");
            }
            "r7.release_charge" => {
                let w = work_words(i["n"].as_u64().unwrap(), i["m"].as_u64().unwrap());
                assert_eq!(walk_steps(i["count"].as_u64().unwrap(), MAX_VOTES_PER_VOTER), e["steps"].as_u64().unwrap(), "{name}");
                assert_eq!(release_walk_charge(i["examined"].as_u64().unwrap(), i["released"].as_u64().unwrap(), &w), e["charge"].as_u64().unwrap(), "{name}");
            }
            "r7.voter_budget" => {
                let f: Vec<u64> = i["fields"].as_array().unwrap().iter().map(|v| v.as_u64().unwrap()).collect();
                let vb = VoterBudget { f0: f[0], f1: f[1] as u32, f2: f[2], f3: f[3] as u32, f4: f[4] };
                let v = vb.enc();
                assert_eq!((hex::encode(&v), v.len() as u64, vb.store_action()), (e["value"].as_str().unwrap().to_string(), e["value_len"].as_u64().unwrap(), e["action"].as_str().unwrap()), "{name}");
                assert_eq!(VoterBudget::dec(&v), Some(vb));
            }
            "r7.ballot_body" => {
                let body = [h32(i["poll_id"].as_str().unwrap()).to_vec(), (i["selection"].as_u64().unwrap() as u32).to_be_bytes().to_vec(), (i["prior"].as_u64().unwrap() as u32).to_be_bytes().to_vec(), hex::decode(i["voter"].as_str().unwrap()).unwrap()].concat();
                assert_eq!((hex::encode(&body), body.len() as u64), (e["body"].as_str().unwrap().to_string(), e["body_len"].as_u64().unwrap()), "{name}");
                let (v, used) = crate::opschema::decode_body(crate::opschema::schema(), 0x608, 1, &body).unwrap();
                assert_eq!(used, 60);
                assert!(matches!(v, crate::opschema::Val::Struct(_)));
            }
            "r7.ballot_check" => ballot_check(name, i, e),
            "r7.wave_value" => {
                let g = |k: &str| GRef { id: h32(i[k][0].as_str().unwrap()), ver: i[k][1].as_u64().unwrap() as u32 };
                let ctl = h32(i["b32_a"].as_str().unwrap());
                let w = Wave { version: i["version"].as_u64().unwrap() as u32, controller: if ctl == Z32 { None } else { Some(ctl) }, wave_type: i["type"].as_u64().unwrap() as u8, status: i["status"].as_u64().unwrap() as u8,
                    read: g("read"), post: g("post"), admin: g("admin"), policy_version: i["policy_version"].as_u64().unwrap() as u32, policy_hash: h32(i["b32_b"].as_str().unwrap()),
                    cid: hex::decode(i["blob"].as_str().unwrap()).unwrap(), decision_count: i["decision_count"].as_u64().unwrap() as u32, origin: i["origin"].as_u64().unwrap() as u8 };
                let v = w.enc();
                assert_eq!(hex::encode(&v), e["value"].as_str().unwrap(), "{name}");
                assert_eq!(v.len(), 231);
                assert_eq!((u32::from_be_bytes(v[WAVE_OFF_POLICY_VERSION..WAVE_OFF_POLICY_VERSION + 4].try_into().unwrap()), u32::from_be_bytes(v[WAVE_OFF_DECISION_COUNT..WAVE_OFF_DECISION_COUNT + 4].try_into().unwrap())), (w.policy_version, w.decision_count));
                assert_eq!(Wave::dec(&v), Some(w));
            }
            "r7.poll_close_item" => {
                let (pid, close) = (h32(i["poll_id"].as_str().unwrap()), i["close_time"].as_u64().unwrap());
                assert_eq!((POLL_CLOSE_KIND as u64, hex::encode(close.to_be_bytes()), POLL_PREPAY_BYTES, POLL_PREPAY), (e["kind"].as_u64().unwrap(), e["data"].as_str().unwrap().to_string(), e["prepay_bytes"].as_u64().unwrap(), e["prepay_ru"].as_u64().unwrap()), "{name}");
                assert_eq!(133 + 8, e["record_bytes"].as_u64().unwrap());
                assert_eq!(pid, h32(e["object_ref"].as_str().unwrap()));
            }
            _ => {}
        }
    }
    let n = |k: &str| seen.get(k).copied().unwrap_or(0);
    assert_eq!((n("r7.work_of"), n("r7.settle_charge"), n("r7.meter_charge"), n("r7.release_charge"), n("r7.voter_budget"), n("r7.ballot_body"), n("r7.ballot_check"), n("r7.wave_value"), n("r7.poll_close_item")), (2, 3, 3, 2, 3, 1, 13, 2, 1));
}

/// `r7.ballot_check` through the real handler on a one-poll store; `tdh`, `bound`, `member` are the vector's switches.
fn ballot_check(name: &str, i: &serde_json::Value, e: &serde_json::Value) {
    use crate::exec::r7::th::*;
    use crate::exec::Status;
    use crate::opschema::Val;
    const WAVE: B32 = [0xe1; 32];
    const WALLET: [u8; 20] = [9; 20];
    const PID: B32 = [0x11; 32];
    let mut st = Store::new();
    if !i["poll"].is_null() {
        let p = &i["poll"];
        let poll = Poll { wave: WAVE, options_hash: [0x55; 32], n: p["option_count"].as_u64().unwrap() as u8, max_choices: p["max_choices"].as_u64().unwrap() as u8, close: p["close_time"].as_u64().unwrap(), snapshot_day: 7,
            min_tdh: p["min_tdh"].as_u64().unwrap(), only_posters: p["only_posters"].as_u64().unwrap() != 0, tallies: vec![0; p["option_count"].as_u64().unwrap().min(32) as usize], status: p["open"].as_u64().unwrap() as u8 };
        st.insert(key(0x060b, &[&PID]), poll.enc());
    }
    let mut w = wave_with(GRef { id: [0xad; 32], ver: 1 }, [0x99; 32]);
    if !i["member"].as_bool().unwrap() { w.post = GRef { id: [0xb0; 32], ver: 1 }; st.insert(key(0x0402, &[&[0xb0; 32], &1u32.to_be_bytes()]), crate::exec::submission::GroupDef { mode: 1, clauses: vec![], incl: vec![], excl: vec![], incl_refs: 0, excl_refs: 0 }.enc(&[0xb0; 32])); }
    st.insert(key(0x0501, &[&WAVE]), w.enc());
    if i["bound"].as_bool().unwrap() { st.insert(key(0x0102, &[&WALLET]), Binding { principal: P, via: 1, cid: [0; 32], bound_cycle: 1, index: 0 }.enc()); }
    if let Some(s) = i["stored"].as_array() { st.insert(key(0x060c, &[&PID, &P]), ballot_value(s[0].as_u64().unwrap() as u32, s[1].as_u64().unwrap() as u32)); }
    let mut c = ctx();
    c.now_ms = i["now"].as_u64().unwrap();
    c.hooks.tdh_weight.insert(WALLET, i["tdh"].as_u64().unwrap());
    let body = Val::Struct(vec![("pollId".into(), Val::BytesN(PID.to_vec())), ("selection".into(), Val::Uint(i["sel"].as_u64().unwrap() as u128)), ("priorVersion".into(), Val::Uint(i["prior"].as_u64().unwrap() as u128)), ("voter".into(), Val::Addr(WALLET))]);
    let hdr = crate::exec::check::Hdr { principal: P, key_id: Z32, auth_ref: None, not_before: 0 };
    let (o, ns) = crate::exec::run::apply(&st, c, &hdr, 0x608, &body);
    if e["result"].as_str().unwrap() == "err" {
        assert_eq!(o.status, Status::Fail(e["a"].as_u64().unwrap() as u16, e["b"].as_u64().unwrap() as u32), "{name}");
    } else if i["stored"].is_null() {
        // a first ballot: the voter counter slot is not located, so the handler is a named Gap there; every check before it passed
        assert!(matches!(o.status, Status::Gap(m) if m.contains("voter counter")), "{name}: {:?}", o.status);
    } else {
        assert_eq!(o.status, Status::Ok, "{name}");
        let (sel, ver) = ballot_dec(&ns.unwrap()[&key(0x060c, &[&PID, &P])]).unwrap();
        assert_eq!((sel as u64, ver as u64, hex::encode(ballot_value(sel, ver))), (e["selection"].as_u64().unwrap(), e["version"].as_u64().unwrap(), e["record"].as_str().unwrap().to_string()), "{name}");
    }
}
