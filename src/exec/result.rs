//! The 060a ResultRecord, its 69-byte Winner row, `score::score` / `score::keep` and `lifecycle::fixed_items` (spec V71.1 / V71.2 / V71.4, 0.29.0 binary [BIN];
//! no tx of these kinds on chain yet). Vectors: `testdata/rule7_v71.json` (`r7.score`, `r7.keep`, `r7.winner_row`, `r7.result_record`, `r7.fixed_items`).
//! These are the building blocks of `settle_step` and `polls::close`; `settle_step` itself (0x609) stays a named Gap (see decisions.rs).
use super::rec::*;
use crate::hash::B32;

/// 060a status (V71.2): 0 counting, 1 skipped, 2 decided, 3 cancelled.
pub const RESULT_COUNTING: u8 = 0;
pub const RESULT_DECIDED: u8 = 2;
/// 060a stage (V71.2): 0 none, 1 scoring, 3 final (2 is a name the binary table has that was not resolved).
pub const STAGE_FINAL: u8 = 3;
/// 060a origin (V71.2): 1 native, 2 legacy.
pub const ORIGIN_NATIVE: u8 = 1;
pub const WINNER_ROW: usize = 69;
pub const RESULT_FIXED: usize = 63;

/// One winner row, wire order of `Vec<Winner>::to_value`: entryId b32, u8, i128 score, u64, u64, u32, all big-endian [INF for the integer byte order]. The three non-score words
/// have no JSON names (in memory: u8 @+0x44, u64 @+0x30, u64 @+0x38, u32 @+0x40).
#[derive(Clone, Debug, PartialEq)]
pub struct Winner { pub entry: B32, pub w8: u8, pub score: i128, pub w64a: u64, pub w64b: u64, pub w32: u32 }
impl Winner {
    fn put(&self, w: W) -> W { w.raw(&self.entry).u8(self.w8).u128(self.score as u128).u64(self.w64a).u64(self.w64b).u32(self.w32) }
    pub fn row(&self) -> Vec<u8> { self.put(W::default()).done() }
    pub fn get(r: &mut Rd) -> Option<Winner> { Some(Winner { entry: r.b32()?, w8: r.u8()?, score: r.u128()? as i128, w64a: r.u64()?, w64b: r.u64()?, w32: r.u32()? }) }
}

/// 060a value `63 + 69 n` bytes (V71.2 `to_fields` order): occurrence u32, status u8, pauseId u32, winners (u32 count, rows), outcomeHash b32, settledHeight u64, stage u8, next u32,
/// origin u8. Key `060a | decisionId | occurrence u64 BE` (42 bytes; polls use the poll id as the first field).
#[derive(Clone, Debug, PartialEq)]
pub struct ResultRecord { pub occurrence: u32, pub status: u8, pub pause_id: u32, pub winners: Vec<Winner>, pub outcome_hash: B32, pub settled_height: u64, pub stage: u8, pub next: u32, pub origin: u8 }
impl ResultRecord {
    pub fn enc(&self) -> Vec<u8> {
        let mut w = W::rec(0x060a).u32(self.occurrence).u8(self.status).u32(self.pause_id).u32(self.winners.len() as u32);
        for x in &self.winners { w = x.put(w); }
        w.raw(&self.outcome_hash).u64(self.settled_height).u8(self.stage).u32(self.next).u8(self.origin).done()
    }
    pub fn dec(v: &[u8]) -> Option<ResultRecord> {
        let mut r = Rd::val(v)?;
        let (occurrence, status, pause_id, n) = (r.u32()?, r.u8()?, r.u32()?, r.u32()? as usize);
        if v.len() != RESULT_FIXED + WINNER_ROW * n { return None; }
        let mut winners = Vec::with_capacity(n);
        for _ in 0..n { winners.push(Winner::get(&mut r)?); }
        Some(ResultRecord { occurrence, status, pause_id, winners, outcome_hash: r.b32()?, settled_height: r.u64()?, stage: r.u8()?, next: r.u32()?, origin: r.u8()? })
    }
    /// What `polls::close` writes (V71.2): {occurrence 0, status 2 decided, pauseId 0, no rows, hash, settledHeight = time, stage 3 final, next 0, origin 1 native}.
    pub fn poll_close(outcome_hash: B32, time: u64) -> ResultRecord {
        ResultRecord { occurrence: 0, status: RESULT_DECIDED, pause_id: 0, winners: vec![], outcome_hash, settled_height: time, stage: STAGE_FINAL, next: 0, origin: ORIGIN_NATIVE }
    }
}
/// 060a key.
pub fn result_key(id: &B32, occurrence: u64) -> Vec<u8> { key(0x060a, &[id, &occurrence.to_be_bytes()]) }

/// A 0604 EntryHistory row (V71.1): t u64, totalAfter i128, integralAt i128 (40 bytes in the spec's count: the three words).
pub type HistRow = (u64, i128, i128);
/// `score::search`: the last row with `t <= x`.
fn search(hist: &[HistRow], x: u64) -> Option<&HistRow> { hist.iter().rev().find(|r| r.0 <= x) }
/// `A(x) = integralAt + totalAfter * (x - t)` of the last row with t <= x; an entry with no row yet contributes 0. `None` = the overflow-checked arithmetic failed (an internal error).
pub fn integral(hist: &[HistRow], x: u64) -> Option<i128> {
    match search(hist, x) { None => Some(0), Some(&(t, total, at)) => at.checked_add(total.checked_mul(i128::from(x - t))?) }
}
/// `score::score(hist, X, Y)` (V71.1): Y > 0 -> `floor((A(X) - A(X - Y)) / Y)`; Y = 0 -> the totalAfter of the last row **strictly before** X, 0 when none.
/// Which config words are X and Y is [INF] (hold_ms is the likely Y), as is the case X < Y (an underflow: `None`).
pub fn score(hist: &[HistRow], x: u64, y: u64) -> Option<i128> {
    if y == 0 { return Some(hist.iter().rev().find(|r| r.0 < x).map_or(0, |r| r.1)); }
    let d = integral(hist, x)?.checked_sub(integral(hist, x.checked_sub(y)?)?)?;
    Some(d.div_euclid(i128::from(y)))
}
/// `score::keep(list, new, k)`: sorted insert into a descending top-k list; below the k-th the entry is dropped, the list never grows past k. The tie direction is [INF]: a later
/// entry equal to an earlier one goes after it (not checked on data).
pub fn keep(list: &mut Vec<(B32, i128)>, new: (B32, i128), k: usize) {
    let pos = list.iter().position(|e| new.1 > e.1).unwrap_or(list.len());
    if pos >= k { return; }
    list.insert(pos, new);
    list.truncate(k);
}

/// V72.3 `keep` over winner rows: a descending top-k list on the key (score, Entry +0x88 = `w64a`, +0x90 = `w64b`, +0xc4 = `w32`, entryId bytes), all descending; the new row goes after
/// every row with a larger key, a position >= k drops it. Entries never changed (imported) have the three words 0, so the larger entryId comes first. Supersedes `keep` for ties.
pub fn keep_winner(list: &mut Vec<Winner>, new: Winner, k: usize) {
    let key = |w: &Winner| (w.score, w.w64a, w.w64b, w.w32, w.entry);
    let pos = list.iter().filter(|e| key(e) > key(&new)).count(); // = the first smaller row on a sorted list (the spec tool counts)
    if pos >= k { return; }
    list.insert(pos, new);
    list.truncate(k);
}

/// V72.2: the window `settle_step` scores with: X = Decision nextResultTime (`+0x108`), Y = time_lock (`+0xa0`); hold_ms is not an argument. The Work word (V72.7) is
/// the number of 0604 reads `score` made; `settle_step` returns the maximum over the entries.
pub fn settle_xy(next_result_time: u64, time_lock: u64) -> (u64, u64) { (next_result_time, time_lock) }
/// The live API's `leaderboard` view clamps X to `min(nextResultTime, now)` only for kind 1 with first_result != 0 and status 2 (published); Y is the same.
pub fn leaderboard_xy(next_result_time: u64, time_lock: u64, now: u64, kind: u8, first_result: u64, status: u8) -> (u64, u64) {
    (if kind == 1 && first_result != 0 && status == 2 { next_result_time.min(now) } else { next_result_time }, time_lock)
}

/// The three 060a shapes `settle_step` writes (V72.5): fresh / partial pass (status 0 counting, stage 1 scoring, no rows, hash 0, settledHeight 0), pause-skipped (status 1, pauseId,
/// stage 3, settledHeight = the call's time) and decided (status 2, stage 3, rows, hash = the config's outcome_template_hash, settledHeight = the call's time). Origin 1, next 0 in all.
/// Stage 2 is never written (the API prints it as `unknown`); status 3 `cancelled` has no writer.
pub fn settle_counting(occurrence: u32) -> ResultRecord { ResultRecord { occurrence, status: RESULT_COUNTING, pause_id: 0, winners: vec![], outcome_hash: Z32, settled_height: 0, stage: 1, next: 0, origin: ORIGIN_NATIVE } }
pub fn settle_skipped(occurrence: u32, pause_id: u32, time: u64) -> ResultRecord { ResultRecord { occurrence, status: 1, pause_id, winners: vec![], outcome_hash: Z32, settled_height: time, stage: STAGE_FINAL, next: 0, origin: ORIGIN_NATIVE } }
pub fn settle_decided(occurrence: u32, winners: Vec<Winner>, outcome_template_hash: B32, time: u64) -> ResultRecord {
    ResultRecord { occurrence, status: RESULT_DECIDED, pause_id: 0, winners, outcome_hash: outcome_template_hash, settled_height: time, stage: STAGE_FINAL, next: 0, origin: ORIGIN_NATIVE }
}

/// `pauses::opening` (V72.6, V75.5) over the decision's 0614 rows (from, until, pauseId), index 0..livePauses: walks from the last index down; `until != 0 && until < time` removes the row
/// (`pauses::remove` is a **swap-remove**: the last row moves into the slot and the list pops), `from > time` skips it, anything else is open (a window ending exactly at `time` is open);
/// `time` is the decision's nextResultTime. `pause_id` = the smallest open id. Returns (opened, pause_id, live_before, removed ids, the rows after the sweep in storage order).
pub fn pauses_opening(rows: &[(u64, u64, u32)], time: u64) -> (bool, Option<u32>, u32, Vec<u32>, Vec<(u64, u64, u32)>) {
    let (mut list, mut removed, mut open) = (rows.to_vec(), vec![], vec![]);
    for i in (0..rows.len()).rev() {
        let r = list[i];
        if r.1 != 0 && r.1 < time { removed.push(r.2); list.swap_remove(i); } else if r.0 <= time { open.push(r.2); }
    }
    (!open.is_empty(), open.iter().copied().min(), rows.len() as u32, removed, list)
}

/// 0612 vote-scan record (voters, scanDay, scanMatter, scanNext, finishedDay), V72.8. `scan_may_start`: import completed, votes_may_start (true at rule 7), `010d.doneDay >= Meta day`,
/// `Meta day > finishedDay`, scanMatter 0. `scan_after_steps` models the per-commit steps: with scanMatter != 0 each step lowers scanNext by one; a step at scanNext 0 ends the scan
/// with (voters, 0, 0, 0, finishedDay := scanDay); with scanMatter 0 a step does nothing. [data: 75 committed rows]. Not wired into an executor (no daily-roll hook in this branch).
pub fn scan_may_start(import_completed: bool, may_start: bool, meta_day: u32, binding_done_day: u32, finished_day: u32, scan_matter: u8) -> bool {
    import_completed && may_start && binding_done_day >= meta_day && meta_day > finished_day && scan_matter == 0
}
pub fn scan_after_steps(rec: (u32, u32, u8, u32, u32), steps: u32) -> (u32, u32, u8, u32, u32) {
    let (voters, day, matter, mut next, fin) = rec;
    if matter == 0 { return rec; }
    for _ in 0..steps {
        if next == 0 { return (voters, 0, 0, 0, day); }
        next -= 1;
    }
    (voters, day, matter, next, fin)
}

/// `lifecycle::fixed_items` (V71.4): the DecisionConfig fields (numbered from `kind` = 0 over the 25-name Debug table) that cannot be replaced (0x100b FROZEN) in a decision's state:
/// with entries -> {1, 25} (item 25 has no config field: it freezes nothing), draft (status 1) without entries -> {22} threshold, published or later without entries -> {14, 15, 16, 17, 22}.
pub fn fixed_items(has_entries: bool, status: u8) -> &'static [u8] {
    if has_entries { &[1, 25] } else if status == 1 { &[22] } else { &[14, 15, 16, 17, 22] }
}
/// The 25 DecisionConfig field names in item order (V71.4); item 25 is out of the table.
pub const CONFIG_FIELDS: [&str; 25] = ["kind", "credit_source", "credit_param", "creditor", "credit_scope", "credit_mode", "min_vote", "max_vote", "per_entry_cap", "participation_start", "participation_end",
    "voting_start", "voting_end", "first_result", "gaps", "rolling", "schedule_end", "time_lock", "winners_per_result", "max_entries_per_author", "outcome_template_hash", "ballots", "threshold", "hold_ms", "max_winners"];

#[cfg(test)]
mod tests {
    use super::*;
    fn h32(s: &str) -> B32 { hex::decode(s).unwrap().try_into().unwrap() }
    fn vectors() -> Vec<serde_json::Value> { serde_json::from_str::<serde_json::Value>(include_str!("../../testdata/rule7_v71.json")).unwrap()["vectors"].as_array().unwrap().clone() }
    fn winner(i: &serde_json::Value) -> Winner {
        Winner { entry: h32(i["entry"].as_str().unwrap()), w8: i["u8"].as_u64().unwrap() as u8, score: i["score"].as_i64().unwrap() as i128, w64a: i["u64a"].as_u64().unwrap(), w64b: i["u64b"].as_u64().unwrap(), w32: i["u32"].as_u64().unwrap() as u32 }
    }
    #[test]
    fn v71_vectors() {
        let (mut sc, mut kp, mut wr, mut rr, mut fi) = (0, 0, 0, 0, 0);
        for x in vectors() {
            let (i, e, name) = (&x["input"], &x["expected"], x["name"].as_str().unwrap());
            match x["kind"].as_str().unwrap() {
                "r7.score" => {
                    let hist: Vec<HistRow> = i["hist"].as_array().unwrap().iter().map(|r| (r[0].as_u64().unwrap(), r[1].as_i64().unwrap() as i128, r[2].as_i64().unwrap() as i128)).collect();
                    assert_eq!(score(&hist, i["X"].as_u64().unwrap(), i["Y"].as_u64().unwrap()), Some(e["score"].as_i64().unwrap() as i128), "{name}");
                    sc += 1;
                }
                "r7.keep" => {
                    let pair = |a: &serde_json::Value| (h32(a[0].as_str().unwrap()), a[1].as_i64().unwrap() as i128);
                    let mut list: Vec<(B32, i128)> = i["winners"].as_array().unwrap().iter().map(pair).collect();
                    keep(&mut list, pair(&i["new"]), i["k"].as_u64().unwrap() as usize);
                    assert_eq!(list, e["top"].as_array().unwrap().iter().map(pair).collect::<Vec<_>>(), "{name}");
                    kp += 1;
                }
                "r7.winner_row" => {
                    let row = winner(i).row();
                    assert_eq!((hex::encode(&row), row.len() as u64), (e["row"].as_str().unwrap().to_string(), e["width"].as_u64().unwrap()), "{name}");
                    wr += 1;
                }
                "r7.result_record" => {
                    let rec = ResultRecord { occurrence: i["occurrence"].as_u64().unwrap() as u32, status: i["status"].as_u64().unwrap() as u8, pause_id: i["pause_id"].as_u64().unwrap() as u32,
                        winners: i["rows"].as_array().unwrap().iter().map(winner).collect(), outcome_hash: h32(i["hash"].as_str().unwrap()), settled_height: i["settled_height"].as_u64().unwrap(),
                        stage: i["stage"].as_u64().unwrap() as u8, next: i["next"].as_u64().unwrap() as u32, origin: i["origin"].as_u64().unwrap() as u8 };
                    let (v, k) = (rec.enc(), result_key(&h32(i["decision"].as_str().unwrap()), i["occurrence"].as_u64().unwrap()));
                    assert_eq!(hex::encode(&v), e["value"].as_str().unwrap(), "{name}");
                    assert_eq!((v.len() as u64, hex::encode(&k), crate::exec::record_size(&k, &v)), (e["value_len"].as_u64().unwrap(), e["key"].as_str().unwrap().to_string(), e["record"].as_u64().unwrap()), "{name}");
                    assert_eq!(ResultRecord::dec(&v), Some(rec), "{name}");
                    rr += 1;
                }
                "r7.fixed_items" => {
                    let items = fixed_items(i["has_entries"].as_bool().unwrap(), i["status"].as_u64().unwrap() as u8);
                    assert_eq!(items.iter().map(|n| *n as u64).collect::<Vec<_>>(), e["items"].as_array().unwrap().iter().map(|n| n.as_u64().unwrap()).collect::<Vec<_>>(), "{name}");
                    let names: Vec<serde_json::Value> = items.iter().map(|n| CONFIG_FIELDS.get(*n as usize).map_or(serde_json::Value::Null, |s| (*s).into())).collect();
                    assert_eq!(names, *e["fields"].as_array().unwrap(), "{name}");
                    fi += 1;
                }
                _ => {}
            }
        }
        assert_eq!((sc, kp, wr, rr, fi), (6, 4, 2, 2, 3));
    }
    #[test]
    fn v72_vectors() {
        let d: serde_json::Value = serde_json::from_str(include_str!("../../testdata/rule7_v72.json")).unwrap();
        let (mut xy, mut tie, mut po, mut sr, mut sg, mut ss) = (0, 0, 0, 0, 0, 0);
        for x in d["vectors"].as_array().unwrap() {
            let (i, e, name) = (&x["input"], &x["expected"], x["name"].as_str().unwrap());
            match x["kind"].as_str().unwrap() {
                "r7.score_xy" => {
                    let (nrt, tl) = (i["next_result_time"].as_u64().unwrap(), i["time_lock"].as_u64().unwrap());
                    let got = if i["live"].as_bool().unwrap_or(false) { leaderboard_xy(nrt, tl, i["now"].as_u64().unwrap(), 1, 1, i["status"].as_u64().unwrap_or(2) as u8) } else { settle_xy(nrt, tl) };
                    assert_eq!(got, (e["X"].as_u64().unwrap(), e["Y"].as_u64().unwrap()), "{name}");
                    xy += 1;
                }
                "r7.keep_tie" => {
                    let w = |r: &serde_json::Value| Winner { entry: h32(r[0].as_str().unwrap()), w8: 0, score: r[1].as_i64().unwrap() as i128, w64a: r[2].as_u64().unwrap(), w64b: r[3].as_u64().unwrap(), w32: r[4].as_u64().unwrap() as u32 };
                    let mut list: Vec<Winner> = i["rows"].as_array().unwrap().iter().map(w).collect();
                    keep_winner(&mut list, w(&i["new"]), i["k"].as_u64().unwrap() as usize);
                    let order: Vec<String> = list.iter().map(|w| format!("{:02x}", w.entry[0])).collect();
                    assert_eq!(order, e["order"].as_array().unwrap().iter().map(|s| s.as_str().unwrap().to_string()).collect::<Vec<_>>(), "{name}");
                    tie += 1;
                }
                "r7.pause_open" => {
                    let rows: Vec<(u64, u64, u32)> = i["rows"].as_array().unwrap().iter().map(|r| (r[0].as_u64().unwrap(), r[1].as_u64().unwrap(), r[2].as_u64().unwrap() as u32)).collect();
                    let (opened, id, live, mut removed, kept) = pauses_opening(&rows, i["time"].as_u64().unwrap());
                    let kept: Vec<u32> = kept.iter().map(|r| r.2).collect();
                    removed.sort();
                    let ids = |k: &str| e[k].as_array().unwrap().iter().map(|n| n.as_u64().unwrap() as u32).collect::<Vec<_>>();
                    assert_eq!((opened as u64, id.map(u64::from), live as u64, removed, kept), (e["opened"].as_u64().unwrap(), e["pause_id"].as_u64(), e["live_before"].as_u64().unwrap(), ids("removed_ids"), ids("kept_ids")), "{name}");
                    po += 1;
                }
                "r7.settle_record" => {
                    let (occ, time) = (i["occurrence"].as_u64().unwrap() as u32, i["time"].as_u64().unwrap());
                    let rec = match i["case"].as_str().unwrap() {
                        "skipped" => settle_skipped(occ, i["pause_id"].as_u64().unwrap() as u32, time),
                        "counting" => settle_counting(occ),
                        _ => settle_decided(occ, i["rows"].as_array().unwrap().iter().map(|r| { let b = [vec![0u8; 4], hex::decode(r.as_str().unwrap()).unwrap()].concat(); Winner::get(&mut Rd::val(&b).unwrap()).unwrap() }).collect(), h32(i["hash"].as_str().unwrap()), time),
                    };
                    let v = rec.enc();
                    assert_eq!((hex::encode(&v), v.len() as u64, hex::encode(&v[..4])), (e["value"].as_str().unwrap().to_string(), e["value_len"].as_u64().unwrap(), e["header"].as_str().unwrap().to_string()), "{name}");
                    sr += 1;
                }
                "r7.scan_gate2" => {
                    let b = |k: &str| i[k].as_bool().unwrap();
                    let n = |k: &str| i[k].as_u64().unwrap() as u32;
                    assert_eq!(scan_may_start(b("import_completed"), b("may_start"), n("meta_day"), n("binding_done_day"), n("finished_day"), n("scan_matter") as u8), e["start"].as_bool().unwrap(), "{name}");
                    sg += 1;
                }
                "r7.scan_steps" => {
                    let r: Vec<u32> = i["rec"].as_array().unwrap().iter().map(|n| n.as_u64().unwrap() as u32).collect();
                    let x: Vec<u32> = e["rec"].as_array().unwrap().iter().map(|n| n.as_u64().unwrap() as u32).collect();
                    assert_eq!(scan_after_steps((r[0], r[1], r[2] as u8, r[3], r[4]), i["steps"].as_u64().unwrap() as u32), (x[0], x[1], x[2] as u8, x[3], x[4]), "{name}");
                    ss += 1;
                }
                _ => {}
            }
        }
        assert_eq!((xy, tie, po, sr, sg, ss), (3, 5, 5, 3, 2, 5));
    }
    #[test]
    fn score_edge_cases() {
        let hist: Vec<HistRow> = vec![(0, 5, 0), (10, 8, 50)];
        assert_eq!(score(&hist, 5, 10), None, "X < Y underflows");
        assert_eq!(score(&[(0, -7, 0)], 10, 10), Some(-7), "negative totals floor, not truncate");
        assert_eq!(score(&[(0, -7, 0)], 3, 2), Some(-7));
        assert_eq!(score(&[(0, 0, 0), (1, -1, 0)], 3, 3), Some(-1), "floor(-2 / 3) = -1");
        assert_eq!(score(&[(0, i128::MAX, 0)], 4, 4), None, "overflow is an internal error, not a wrap");
    }
}
