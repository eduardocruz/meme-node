//! Consolidation pairs and clusters (S6).
use super::registry::Registry;
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Register,
    Revoke,
}

/// A kept delegation event.
#[derive(Debug, Clone)]
pub struct Event {
    pub block: u64,
    pub tx_index: u64,
    pub log_index: u64,
    pub kind: Kind,
    pub from: String,
    pub to: String,
    pub collection_addr: String,
    pub use_case: ruint::aliases::U256,
    pub timestamp: Option<u64>,
}

pub fn pair_key(a: &str, b: &str) -> String {
    if a <= b { format!("{a}-{b}") } else { format!("{b}-{a}") }
}

/// Row = [w1, w2, pos, confirmed, t1, t2].
#[derive(Debug, Clone)]
pub struct Row {
    pub w1: String,
    pub w2: String,
    pub pos: (u64, u64, u64),
    pub confirmed: bool,
    pub t1: Option<u64>,
    pub t2: Option<u64>,
}

/// S6.2 on kept events in canonical order.
pub fn pair_rows(events: &[&Event]) -> HashMap<String, Row> {
    let mut rows: HashMap<String, Row> = HashMap::new();
    for e in events {
        let (a, b) = (&e.from, &e.to);
        let pos = (e.block, e.tx_index, e.log_index);
        let t = e.timestamp;
        let k = pair_key(a, b);
        match e.kind {
            Kind::Register => match rows.get_mut(&k) {
                None => {
                    rows.insert(k, Row { w1: a.clone(), w2: b.clone(), pos, confirmed: false, t1: t, t2: None });
                }
                Some(r) if r.w1 == *a => {
                    if t.is_some() {
                        r.t1 = t;
                    }
                }
                Some(r) => {
                    let t1 = r.t1;
                    *r = Row { w1: b.clone(), w2: a.clone(), pos, confirmed: true, t1, t2: t };
                }
            },
            Kind::Revoke => {
                let Some(r) = rows.get_mut(&k) else { continue };
                if r.w1 == *a {
                    if r.confirmed {
                        let t2 = r.t2;
                        *r = Row { w1: b.clone(), w2: a.clone(), pos, confirmed: false, t1: t2, t2: None };
                    } else {
                        rows.remove(&k);
                    }
                } else {
                    let t1 = r.t1;
                    *r = Row { w1: b.clone(), w2: a.clone(), pos, confirmed: false, t1, t2: None };
                }
            }
        }
    }
    rows
}

/// S6.3. Returns (clusters in emission order, singletons of P, wallets of `all_wallets` never in a pair).
pub fn clusters(
    rows: &HashMap<String, Row>,
    reg: &Registry,
    all_wallets: &[String],
) -> (Vec<Vec<String>>, Vec<String>, Vec<String>) {
    let conf: HashMap<String, &Row> = rows.iter().filter(|(_, r)| r.confirmed).map(|(k, r)| (k.clone(), r)).collect();
    let mut qs: Vec<&Row> = conf.values().copied().collect();
    qs.sort_by(|x, y| {
        (std::cmp::Reverse(x.pos.0), pair_key(&x.w1, &x.w2)).cmp(&(std::cmp::Reverse(y.pos.0), pair_key(&y.w1, &y.w2)))
    });
    let mut q: Vec<(String, String)> = qs.iter().map(|r| (r.w1.clone(), r.w2.clone())).collect();
    let p: HashSet<String> = q.iter().map(|(a, b)| pair_key(a, b)).collect();
    let act = reg.consolidation_gate_activation_s;

    let fresh = |x: &str, y: &str| -> bool {
        match conf.get(pair_key(x, y).as_str()) {
            Some(r) => matches!((r.t1, r.t2), (Some(a), Some(b)) if a >= act && b >= act),
            None => false,
        }
    };
    let can_join = |c: &[String], n: &str| -> bool {
        if c.iter().any(|x| !p.contains(&pair_key(x, n))) {
            return false;
        }
        if c.len() < reg.consolidation_ungated_max_wallets as usize {
            return true;
        }
        let mut d: Vec<&str> = c.iter().map(|s| s.as_str()).collect();
        d.push(n);
        d.iter().any(|m| d.iter().all(|x| x == m || fresh(m, x)))
    };

    let mut used: HashSet<String> = HashSet::new();
    let mut out: Vec<Vec<String>> = Vec::new();
    while !q.is_empty() {
        let (w1, w2) = q.remove(0);
        if used.contains(&w1) || used.contains(&w2) {
            continue;
        }
        let mut c = vec![w1, w2];
        let mut added = true;
        while c.len() < reg.consolidation_max_wallets as usize && added {
            added = false;
            for idx in 0..q.len() {
                let (c1, c2) = (&q[idx].0, &q[idx].1);
                let n = if c.contains(c1) && !c.contains(c2) && !used.contains(c2) {
                    Some(c2.clone())
                } else if c.contains(c2) && !c.contains(c1) && !used.contains(c1) {
                    Some(c1.clone())
                } else {
                    None
                };
                if let Some(n) = n {
                    if can_join(&c, &n) {
                        c.push(n);
                        q.remove(idx);
                        added = true;
                        break;
                    }
                }
            }
        }
        used.extend(c.iter().cloned());
        out.push(c);
    }
    let in_p: HashSet<String> = p.iter().flat_map(|k| k.split('-').map(String::from).collect::<Vec<_>>()).collect();
    let mut singles: Vec<String> = in_p.difference(&used).cloned().collect();
    singles.sort();
    let mut never: Vec<String> = all_wallets.iter().filter(|w| !in_p.contains(*w)).cloned().collect::<HashSet<_>>().into_iter().collect();
    never.sort();
    (out, singles, never)
}
