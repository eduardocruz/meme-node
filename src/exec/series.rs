//! The decision schedule and the 0601 / DecisionConfig byte layout (spec V75.1 / V75.2, 0.29.0 `series::next_time` 0x1032bcd90, `schedule_step` 0x1033c84c0; [BIN], no tx on chain yet).
//! Vectors: `testdata/rule7_v75.json`.
use super::Res;

pub const ERR_SUM0: &str = "a rolling series whose gaps sum to 0";
pub const ERR_OCC: &str = "an occurrence index past 2^32 - 1";
pub const ERR_TIME: &str = "a result time past 2^64 - 1";
#[derive(Clone, Debug, PartialEq)]
pub enum Next { None, Some(u32, u64), Err(&'static str) }

/// `series::next_time(gaps, rolling, schedule_end, n, base, now)` (V75.1): the candidate is occurrence n + 1 at `base + gaps[n mod L]`; a rolling series bulk-skips whole cycles when the candidate
/// is not after `now`, then every series steps `t += gaps[c mod L]` until `t > now` (a finite list gives up once `L < c`); `schedule_end != 0 && t > schedule_end` is None (t == end is kept).
/// 128-bit arithmetic, the counter must fit u32 and the time u64. The new occurrence and due time are strictly after `now`: missed occurrences are skipped, not settled.
pub fn next_time(gaps: &[u64], rolling: u8, schedule_end: u64, n: u32, base: u64, now: u64) -> Next {
    let l = gaps.len() as u128;
    if l == 0 { return Next::None; }
    let g = |c: u128| u128::from(gaps[(c % l) as usize]);
    let (now, end) = (u128::from(now), u128::from(schedule_end));
    let mut t = u128::from(base) + g(u128::from(n));
    let mut c = u128::from(n) + 1;
    if rolling == 1 && t <= now {
        let s: u128 = gaps.iter().map(|x| u128::from(*x)).sum();
        if s == 0 { return Next::Err(ERR_SUM0); }
        let q = (now - t) / s;
        c += q * l;
        t += q * s;
    }
    if rolling != 0 {
        while t <= now { t += g(c); c += 1; }
    } else {
        while t <= now {
            if l < c { return Next::None; }
            t += g(c);
            c += 1;
        }
        if l < c { return Next::None; }
    }
    if end != 0 && t > end { return Next::None; }
    if c >> 32 != 0 { return Next::Err(ERR_OCC); }
    if t >> 64 != 0 { return Next::Err(ERR_TIME); }
    Next::Some(c as u32, t as u64)
}

/// 0601 value layout (V75.2): header 06010001 + 17 slots = 355 + 8 g bytes (387 + 8 g with a creditor). `s = 8 g + creditor bytes (0 or 32)` shifts every offset after the config's creditor
/// field; the slots after the config sit at `292 + s`.
pub const DEC_CONFIG_AT: usize = 115;
pub const DEC_BASE_LEN: usize = 355;
/// Config wire offsets for g = 0, creditor absent (V75.2 table); `+ cs` after the creditor, `+ 8 g + cs` after the gaps list.
pub const CFG_KIND: usize = 0;
pub const CFG_CREDITOR: usize = 34; // presence byte; the 32 creditor bytes follow at 35 when it is 1
pub const CFG_FIRST_RESULT: usize = 93;
pub const CFG_GAPS: usize = 101;
pub const CFG_ROLLING: usize = 105; // + 8 g
pub const CFG_SCHEDULE_END: usize = 106;
pub const CFG_TIME_LOCK: usize = 114;
pub const CFG_WINNERS: usize = 122;
pub const CFG_MAX_ENTRIES_AUTHOR: usize = 123;
pub const CFG_OUTCOME_HASH: usize = 124;
pub const CFG_THRESHOLD: usize = 157;
pub const CFG_HOLD_MS: usize = 165;
pub const CFG_MAX_WINNERS: usize = 173;
/// Decision slots after the config (value offset at s = 0).
pub const SLOT_OCCURRENCE: usize = 292;
pub const SLOT_DUE: usize = 296;
pub const SLOT_PHASE: usize = 304;
pub const SLOT_ENTRY_COUNT: usize = 305;
pub const SLOT_LIVE_PAUSES: usize = 346;
pub const SLOT_ENDED_HEIGHT: usize = 347;
pub const SLOT_STATUS: usize = 40;

/// A parsed 0601 value: the gap count g (read from the config), the creditor shift cs and s = 8 g + cs.
#[derive(Clone, Debug)]
pub struct View { pub g: usize, pub cs: usize, pub s: usize }
impl View {
    /// The creditor presence byte (config +34, value offset 149): 0 = absent, 1 = followed by 32 bytes. Any other byte is not a layout the codec writes.
    pub fn creditor_shift(dv: &[u8]) -> Option<usize> {
        match *dv.get(DEC_CONFIG_AT + CFG_CREDITOR)? { 0 => Some(0), 1 => Some(32), _ => None }
    }
    /// The gap count sits at config +101 plus the creditor's 32 bytes when present (49,202: a 387-byte value is g = 0 WITH a creditor; the old read at 216 landed inside the creditor bytes).
    pub fn of(dv: &[u8]) -> Option<View> {
        let cs = Self::creditor_shift(dv)?;
        let at = DEC_CONFIG_AT + CFG_GAPS + cs;
        let g = u32::from_be_bytes(dv.get(at..at + 4)?.try_into().ok()?) as usize;
        // a rule-20 (schema 2) record has the `everMainStage` byte after every other field; no offset moves
        let v2 = usize::from(dv.get(2..4)? == [0, 2]);
        (dv.len() == DEC_BASE_LEN + 8usize.checked_mul(g)?.checked_add(cs)? + v2).then(|| View { g, cs, s: 8 * g + cs })
    }
    fn u64_at(dv: &[u8], o: usize) -> u64 { u64::from_be_bytes(dv[o..o + 8].try_into().unwrap()) }
    fn u32_at(dv: &[u8], o: usize) -> u32 { u32::from_be_bytes(dv[o..o + 4].try_into().unwrap()) }
    pub fn gaps(&self, dv: &[u8]) -> Vec<u64> { (0..self.g).map(|i| Self::u64_at(dv, DEC_CONFIG_AT + CFG_GAPS + self.cs + 4 + 8 * i)).collect() }
    pub fn rolling(&self, dv: &[u8]) -> u8 { dv[DEC_CONFIG_AT + CFG_ROLLING + self.s] }
    pub fn schedule_end(&self, dv: &[u8]) -> u64 { Self::u64_at(dv, DEC_CONFIG_AT + CFG_SCHEDULE_END + self.s) }
    pub fn time_lock(&self, dv: &[u8]) -> u64 { Self::u64_at(dv, DEC_CONFIG_AT + CFG_TIME_LOCK + self.s) }
    pub fn winners_per_result(&self, dv: &[u8]) -> u8 { dv[DEC_CONFIG_AT + CFG_WINNERS + self.s] }
    pub fn outcome_hash(&self, dv: &[u8]) -> [u8; 32] { dv[DEC_CONFIG_AT + CFG_OUTCOME_HASH + self.s..DEC_CONFIG_AT + CFG_OUTCOME_HASH + self.s + 32].try_into().unwrap() }
    pub fn first_result(&self, dv: &[u8]) -> u64 { Self::u64_at(dv, DEC_CONFIG_AT + CFG_FIRST_RESULT + self.cs) }
    pub fn kind(dv: &[u8]) -> u8 { dv[DEC_CONFIG_AT + CFG_KIND] }
    pub fn occurrence(&self, dv: &[u8]) -> u32 { Self::u32_at(dv, SLOT_OCCURRENCE + self.s) }
    pub fn due(&self, dv: &[u8]) -> u64 { Self::u64_at(dv, SLOT_DUE + self.s) }
    pub fn phase(&self, dv: &[u8]) -> u8 { dv[SLOT_PHASE + self.s] }
    pub fn entry_count(&self, dv: &[u8]) -> u32 { Self::u32_at(dv, SLOT_ENTRY_COUNT + self.s) }
    pub fn live_pauses(&self, dv: &[u8]) -> u8 { dv[SLOT_LIVE_PAUSES + self.s] }
    pub fn set_live_pauses(&self, dv: &mut [u8], n: u8) { dv[SLOT_LIVE_PAUSES + self.s] = n; }
    /// `schedule_step` (V75.1): archived (4) -> phase := 1 only; else `next_time(config, occurrence, due, now)`: None -> status 3 and endedHeight := the block height (due and occurrence unchanged),
    /// Some -> occurrence and due rewritten. time_lock is not read. A next_time error is an internal error.
    pub fn schedule_step(&self, dv: &mut [u8], height: u64, now: u64) -> Result<(), Res> {
        if dv[SLOT_STATUS] == 4 { dv[SLOT_PHASE + self.s] = 1; return Ok(()); }
        match next_time(&self.gaps(dv), self.rolling(dv), self.schedule_end(dv), self.occurrence(dv), self.due(dv), now) {
            Next::None => { dv[SLOT_STATUS] = 3; dv[SLOT_ENDED_HEIGHT + self.s..SLOT_ENDED_HEIGHT + self.s + 8].copy_from_slice(&height.to_be_bytes()); }
            Next::Some(c, t) => { dv[SLOT_OCCURRENCE + self.s..SLOT_OCCURRENCE + self.s + 4].copy_from_slice(&c.to_be_bytes()); dv[SLOT_DUE + self.s..SLOT_DUE + self.s + 8].copy_from_slice(&t.to_be_bytes()); }
            Next::Err(m) => return Err(Res::Internal(m)),
        }
        Ok(())
    }
}
/// `lifecycle::open` times (V75.1): due := first_result, occurrence := 0; `first_result != 0 && first_result <= now` is 0x260f; first_result 0 means no schedule (due 0).
pub fn open_times(first_result: u64, now: u64) -> Result<(u32, u64), u16> { if first_result != 0 && first_result <= now { Err(0x260f) } else { Ok((0, first_result)) } }

#[cfg(test)]
mod tests {
    use super::*;
    fn d() -> serde_json::Value { serde_json::from_str(include_str!("../../testdata/rule7_v75.json")).unwrap() }
    fn u(v: &serde_json::Value) -> u64 { v.as_u64().unwrap() }
    fn gaps(v: &serde_json::Value) -> Vec<u64> { v.as_array().unwrap().iter().map(u).collect() }
    #[test]
    fn next_time_vectors() {
        let mut n = 0;
        for x in d()["vectors"].as_array().unwrap().iter().filter(|x| x["kind"] == "r7.next_time") {
            let i = &x["input"];
            let r = next_time(&gaps(&i["gaps"]), u(&i["rolling"]) as u8, u(&i["schedule_end"]), u(&i["n"]) as u32, u(&i["base"]), u(&i["now"]));
            let e = x["expected"]["result"].as_array().unwrap();
            let want = match e[0].as_str().unwrap() { "none" => Next::None, "some" => Next::Some(u(&e[1]) as u32, u(&e[2])), _ => Next::Err(match e[1].as_str().unwrap() { ERR_SUM0 => ERR_SUM0, ERR_OCC => ERR_OCC, _ => ERR_TIME }) };
            assert_eq!(r, want, "{}", x["name"]);
            n += 1;
        }
        assert_eq!(n, 13);
    }
    /// a Decision value of g gaps with the config fields the schedule reads
    fn dec_value(gaps: &[u64], rolling: u8, end: u64, status: u8, occ: u32, due: u64, phase: u8) -> Vec<u8> {
        let mut v = vec![0u8; 355 + 8 * gaps.len()];
        v[..4].copy_from_slice(&[6, 1, 0, 1]);
        let at = DEC_CONFIG_AT + CFG_GAPS;
        v[at..at + 4].copy_from_slice(&(gaps.len() as u32).to_be_bytes());
        for (i, g) in gaps.iter().enumerate() { v[at + 4 + 8 * i..at + 12 + 8 * i].copy_from_slice(&g.to_be_bytes()); }
        let s = 8 * gaps.len();
        v[DEC_CONFIG_AT + CFG_ROLLING + s] = rolling;
        v[DEC_CONFIG_AT + CFG_SCHEDULE_END + s..DEC_CONFIG_AT + CFG_SCHEDULE_END + s + 8].copy_from_slice(&end.to_be_bytes());
        v[SLOT_STATUS] = status;
        v[SLOT_OCCURRENCE + s..SLOT_OCCURRENCE + s + 4].copy_from_slice(&occ.to_be_bytes());
        v[SLOT_DUE + s..SLOT_DUE + s + 8].copy_from_slice(&due.to_be_bytes());
        v[SLOT_PHASE + s] = phase;
        v
    }
    #[test]
    fn schedule_step_vectors() {
        let mut n = 0;
        for x in d()["vectors"].as_array().unwrap().iter().filter(|x| x["kind"] == "r7.schedule_step") {
            let (i, e) = (&x["input"]["decision"], &x["expected"]["decision"]);
            let mut v = dec_value(&gaps(&i["gaps"]), u(&i["rolling"]) as u8, u(&i["schedule_end"]), u(&i["status"]) as u8, u(&i["occurrence"]) as u32, u(&i["due"]), u(&i["phase"]) as u8);
            let w = View::of(&v).unwrap();
            w.schedule_step(&mut v, u(&x["input"]["height"]), u(&x["input"]["now"])).unwrap();
            let eh = u64::from_be_bytes(v[SLOT_ENDED_HEIGHT + w.s..SLOT_ENDED_HEIGHT + w.s + 8].try_into().unwrap());
            assert_eq!((v[SLOT_STATUS] as u64, w.occurrence(&v) as u64, w.due(&v), w.phase(&v) as u64, eh), (u(&e["status"]), u(&e["occurrence"]), u(&e["due"]), u(&e["phase"]), u(&e["ended_height"])), "{}", x["name"]);
            n += 1;
        }
        assert_eq!(n, 3);
    }
    #[test]
    fn open_vectors() {
        for x in d()["vectors"].as_array().unwrap().iter().filter(|x| x["kind"] == "r7.open_decision") {
            let (fr, now) = (u(&x["input"]["decision"]["first_result"]), u(&x["input"]["now"]));
            let code = open_times(fr, now).err().map_or(0, |c| c as u64);
            assert_eq!(code, u(&x["expected"]["code"]), "{}", x["name"]);
            if let Ok((occ, due)) = open_times(fr, now) { assert_eq!((occ as u64, due), (u(&x["expected"]["decision"]["occurrence"]), u(&x["expected"]["decision"]["due"]))); }
        }
    }
    #[test]
    fn config_wire_and_decision_layout() {
        let d = d();
        for x in d["vectors"].as_array().unwrap().iter().filter(|x| x["kind"] == "r7.config_wire") {
            let (c, e) = (&x["input"]["config"], &x["expected"]);
            let hex = hex::decode(e["hex"].as_str().unwrap()).unwrap();
            assert_eq!(hex.len() as u64, u(&e["length"]));
            let cs = if c["creditor"].is_null() { 0 } else { 32 };
            let mut v = vec![0u8; 4 + 351 + 8 * c["gaps"].as_array().unwrap().len() + cs];
            v[DEC_CONFIG_AT..DEC_CONFIG_AT + hex.len()].copy_from_slice(&hex);
            let w = View::of(&v).unwrap();
            assert_eq!((w.g, w.cs), (c["gaps"].as_array().unwrap().len(), cs), "{}", x["name"]);
            assert_eq!(View::kind(&v) as u64, u(&c["kind"]));
            assert_eq!((w.first_result(&v), w.gaps(&v), w.rolling(&v) as u64, w.schedule_end(&v), w.time_lock(&v), w.winners_per_result(&v) as u64),
                (u(&c["first_result"]), gaps(&c["gaps"]), u(&c["rolling"]), u(&c["schedule_end"]), u(&c["time_lock"]), u(&c["winners_per_result"])));
            assert_eq!(hex::encode(w.outcome_hash(&v)), c["outcome_template_hash"].as_str().unwrap());
            let g = c["gaps"].as_array().unwrap().len();
            let o = &e["offsets"];
            if cs == 0 && g == 3 {
                assert_eq!((u(&o["rolling"]) as usize, u(&o["time_lock"]) as usize, u(&o["outcome_template_hash"]) as usize, u(&o["threshold"]) as usize, u(&o["hold_ms"]) as usize, u(&o["max_winners"]) as usize),
                    (CFG_ROLLING + 8 * g, CFG_TIME_LOCK + 8 * g, CFG_OUTCOME_HASH + 8 * g, CFG_THRESHOLD + 8 * g, CFG_HOLD_MS + 8 * g, CFG_MAX_WINNERS + 8 * g));
            }
        }
        for x in d["vectors"].as_array().unwrap().iter().filter(|x| x["kind"] == "r7.decision_layout") {
            let (g, o) = (u(&x["input"]["g"]) as usize + if x["input"]["creditor"].as_bool().unwrap_or(false) { 4 } else { 0 }, &x["expected"]["offsets"]); // a creditor shifts like four gap slots
            assert_eq!(u(&x["expected"]["total"]) as usize, DEC_BASE_LEN + 8 * g);
            assert_eq!((u(&o["status"]) as usize, u(&o["config"]) as usize, u(&o["nextOccurrence"]) as usize, u(&o["nextResultTime"]) as usize, u(&o["phase"]) as usize, u(&o["entryCount"]) as usize, u(&o["livePauses"]) as usize, u(&o["endedHeight"]) as usize),
                (SLOT_STATUS, DEC_CONFIG_AT, SLOT_OCCURRENCE + 8 * g, SLOT_DUE + 8 * g, SLOT_PHASE + 8 * g, SLOT_ENTRY_COUNT + 8 * g, SLOT_LIVE_PAUSES + 8 * g, SLOT_ENDED_HEIGHT + 8 * g));
        }
    }
    /// 49,202: a 387-byte value (g = 0 with a creditor) whose bytes at the old gap-count offset (216) are creditor bytes, not a count.
    #[test]
    fn creditor_value_387_bytes_g0_49202() {
        let mut v = vec![0u8; 387];
        v[..4].copy_from_slice(&[6, 1, 0, 1]);
        v[DEC_CONFIG_AT + CFG_CREDITOR] = 1;
        v[DEC_CONFIG_AT + CFG_CREDITOR + 1..DEC_CONFIG_AT + CFG_CREDITOR + 33].copy_from_slice(&[0xa5; 32]);
        // the old reader saw bytes here as the gap count; make it the observed 418 to be explicit
        let old = DEC_CONFIG_AT + CFG_GAPS;
        v[old..old + 4].copy_from_slice(&418u32.to_be_bytes());
        let w = View::of(&v).expect("387 bytes with the creditor flag is g = 0 + creditor");
        assert_eq!((w.g, w.cs, w.s), (0, 32, 32));
        assert!(w.gaps(&v).is_empty());
        // g = 2 with a creditor: 387 + 16
        let mut v2 = vec![0u8; 403];
        v2[DEC_CONFIG_AT + CFG_CREDITOR] = 1;
        let at = DEC_CONFIG_AT + CFG_GAPS + 32;
        v2[at..at + 4].copy_from_slice(&2u32.to_be_bytes());
        v2[at + 4..at + 12].copy_from_slice(&7u64.to_be_bytes());
        v2[at + 12..at + 20].copy_from_slice(&9u64.to_be_bytes());
        let w2 = View::of(&v2).unwrap();
        assert_eq!((w2.g, w2.cs, w2.gaps(&v2)), (2, 32, vec![7, 9]));
        // a length that disagrees, or a presence byte that is not 0 / 1, is still refused
        assert!(View::of(&v2[..400]).is_none());
        v2[DEC_CONFIG_AT + CFG_CREDITOR] = 2;
        assert!(View::of(&v2).is_none());
    }
}
