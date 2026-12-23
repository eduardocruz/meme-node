//! Every kind of transaction we know about, in the words of the official app's Transactions page (docs/TX-COVERAGE.md),
//! with an icon, how well the Watcher understands it, and the chain op code(s) behind it. One table, used by the Meme
//! Watcher page for `GET /api/txtypes` (the list) and `GET /api/block/<height>/txs` (what one block holds).
//!
//! Static data only. Statuses come from TX-COVERAGE.md section 2 and must be edited together with it: `V` there is
//! `Status::Checked`, `M` and `G` are `Status::Understood`, `N` is `Status::NotYet`.
use serde_json::{json, Value};
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    /// Modelled and reproduced against real blocks: "The Watcher checks this".
    Checked,
    /// Modelled from the written rules or the app, no real example reproduced yet (or only partly).
    Understood,
    /// Not modelled yet (or not even readable yet).
    NotYet,
}

impl Status {
    pub fn key(self) -> &'static str {
        match self {
            Status::Checked => "checked",
            Status::Understood => "understood",
            Status::NotYet => "not_yet",
        }
    }
    pub fn plain(self) -> &'static str {
        match self {
            Status::Checked => "The Watcher checks this",
            Status::Understood => "Understood, not yet verified",
            Status::NotYet => "Not understood yet",
        }
    }
}

pub struct TxType {
    pub group: &'static str,
    pub icon: &'static str,
    pub name: &'static str,
    /// Op codes this kind of transaction is made of (empty: not on chain yet, or its code is not known).
    pub ops: &'static [u16],
    pub status: Status,
    /// A few plain words about the limits of what we know.
    pub note: &'static str,
    /// Some screens of the official app use the same op code as another one; the count is then shown only on the entry named here.
    pub counted_under: Option<&'static str>,
}

const fn t(group: &'static str, icon: &'static str, name: &'static str, ops: &'static [u16], status: Status, note: &'static str) -> TxType {
    TxType { group, icon, name, ops, status, note, counted_under: None }
}
const fn same(group: &'static str, icon: &'static str, name: &'static str, ops: &'static [u16], status: Status, note: &'static str, under: &'static str) -> TxType {
    TxType { group, icon, name, ops, status, note, counted_under: Some(under) }
}

use Status::{Checked as C, NotYet as N, Understood as U};

pub const G_MONEY: &str = "Money";
pub const G_IDENTITY: &str = "Identity";
pub const G_AI: &str = "AI providers";
pub const G_LENT: &str = "Lent TDH";
pub const G_SHARED: &str = "Shared wallets and signing rules";
pub const G_DEVICE: &str = "Your 6529 wallet (on your device)";
pub const G_OTHER: &str = "Seen on the chain, not on the Transactions page";

/// Order matters: the first entry of an op code without `counted_under` gives that code its name in a block's list.
pub const TYPES: &[TxType] = &[
    // Money
    t(G_MONEY, "💸", "Send", &[0x901], C, "Checked for sends from a plain wallet; sends from an identity or a shared wallet are not covered yet."),
    t(G_MONEY, "⏸️", "Hold a payment", &[0x0b01], N, "Opens an escrow. We know its code, not what it does to the ledger."),
    same(G_MONEY, "🏆", "Put up a prize", &[0x0b01], N, "Opens an escrow too (the same code as holding a payment). We do not know what it does to the ledger.", "Hold a payment"),
    t(G_MONEY, "🧾", "Act on an escrow", &[0x0b02, 0x0b03, 0x0b04, 0x0b05], N, "Add, pay out, send back or cancel. We know the codes, not what they do to the ledger."),
    t(G_MONEY, "📥", "Claim transfers", &[0x903], U, "Written from the rules; nobody has used it on the chain yet."),
    t(G_MONEY, "🤲", "Pay others' fees", &[0xa01], N, "Its layout changed in version 0.31.2 of the app. We know the new layout (who is covered, which actions, the per-action, per-person, total and daily limits, flags and an end date), but not what it does to the ledger."),
    t(G_MONEY, "📋", "Your sponsorships", &[0xa02], N, "Ending a sponsorship only names the sponsorship (its id). We do not know what it does to the ledger."),
    // Identity
    t(G_IDENTITY, "🏷️", "Claim or change a handle", &[0x103], C, "One case is still off by a small amount of fee."),
    t(G_IDENTITY, "🔗", "Add a wallet", &[0x10f], C, "The fee for the newest rules was fitted to a single example."),
    t(G_IDENTITY, "🚪", "Leave the identity", &[0x110, 0x112], U, "The older form is understood; the newer form cannot even be read yet."),
    t(G_IDENTITY, "🔑", "Add a delegation", &[0x120], C, ""),
    t(G_IDENTITY, "🚫", "Revoke a delegation", &[0x121], C, ""),
    t(G_IDENTITY, "⭐", "Give REP or NIC", &[0x701], C, "Ratings paid for with lent TDH are not covered yet."),
    t(G_IDENTITY, "✏️", "Add or change a detail", &[0x131], C, ""),
    t(G_IDENTITY, "🗑️", "Remove a detail", &[0x132], U, "Nobody has used it on the chain yet."),
    t(G_IDENTITY, "🔀", "Merge two identities", &[0x113], U, "Seen once on the chain; other kinds of merge are not covered."),
    t(G_IDENTITY, "✅", "Finish a merge", &[0x114], N, "Not worked out yet."),
    t(G_IDENTITY, "🔓", "Release the handle", &[0x130], N, "It cannot even be read yet."),
    same(G_IDENTITY, "🧑‍💼", "Appoint a delegation manager", &[0x120], U, "Uses the same kind of transaction as adding a delegation; the manager's own rules are not covered.", "Add a delegation"),
    t(G_IDENTITY, "📝", "Set a delegation as a manager", &[0x122], N, "It cannot even be read yet."),
    t(G_IDENTITY, "❌", "Remove a delegation as a manager", &[0x123], N, "It cannot even be read yet."),
    t(G_IDENTITY, "🙅", "Refuse a delegation", &[0x124], N, "It cannot even be read yet."),
    // AI providers
    t(G_AI, "🤖", "Become an AI provider", &[0x1004], N, "We know its layout but not what it does to the ledger."),
    t(G_AI, "🛠️", "Change your provider listing", &[0x1005], N, "We know its layout but not what it does to the ledger."),
    t(G_AI, "🗝️", "Publish serving keys", &[0x1009], N, "We know its code, not what it does to the ledger."),
    same(G_AI, "📜", "Post a signed key list", &[0x1009], N, "The same code as publishing serving keys, in its second form.", "Publish serving keys"),
    // Lent TDH
    t(G_LENT, "🎁", "Lend TDH", &[0x801], N, "Open on the chain since 4 December; none seen yet."),
    t(G_LENT, "↩️", "Take back lent TDH", &[0x802], N, "None seen yet."),
    t(G_LENT, "⏳", "Change when lent TDH ends", &[0x803], N, "None seen yet."),
    t(G_LENT, "🌟", "Rate with lent TDH", &[0x804], N, "None seen yet."),
    // Shared wallets and signing rules
    t(G_SHARED, "✍️", "Sign a request", &[], N, "A second signature on someone else's request; the Watcher cannot follow these yet."),
    t(G_SHARED, "👥", "Shared wallets", &[0x108, 0x109, 0x10b, 0x10c], U, "Written from the rules; nobody has used it on the chain yet."),
    t(G_SHARED, "🏗️", "Create a shared wallet", &[0x10a], U, "Written from the rules; nobody has used it on the chain yet."),
    t(G_SHARED, "📏", "Signing rules", &[0x105, 0x106], U, "Seen once, and that one is not fully reproduced."),
    // The wallet on the device
    same(G_DEVICE, "📱", "Pay", &[0x901], N, "Payments with a daily limit, a passkey or a held payment are not covered yet.", "Send"),
    t(G_DEVICE, "🔐", "Lock", &[0x140], N, "It cannot even be read yet."),
    same(G_DEVICE, "⏱️", "Daily limit", &[0x105], U, "Seen once, and that one is not fully reproduced.", "Signing rules"),
    same(G_DEVICE, "🛟", "Recovery contacts", &[0x105, 0x106], U, "Seen once, and that one is not fully reproduced.", "Signing rules"),
    same(G_DEVICE, "💻", "Devices", &[0x105, 0x106, 0x10b], U, "Seen once, and that one is not fully reproduced.", "Signing rules"),
    // Seen on the chain but not on the Transactions page (and the rest of the op list)
    t(G_OTHER, "🆕", "Create an identity", &[0x101], C, ""),
    t(G_OTHER, "👤", "Change an identity's profile", &[0x102], C, ""),
    t(G_OTHER, "🛂", "Change who controls an account", &[0x104], N, "Not worked out yet."),
    t(G_OTHER, "📌", "Keep a wallet in an identity", &[0x10d], U, "Written from the rules; nobody has used it on the chain yet."),
    t(G_OTHER, "👋", "Leave an identity (the wallet's side)", &[0x10e], U, "Written from the rules; nobody has used it on the chain yet."),
    t(G_OTHER, "⏭️", "Skip a number", &[0x201], U, "Written from the rules; nobody has used it on the chain yet."),
    t(G_OTHER, "🪪", "Give a key permission", &[0x301], C, "Checked for key grants."),
    t(G_OTHER, "🤝", "Accept a key permission", &[0x302], N, "Not worked out yet."),
    t(G_OTHER, "🧯", "Take a key permission back", &[0x303], U, "Written from the rules; nobody has used it on the chain yet."),
    t(G_OTHER, "👪", "Groups and roles", &[0x401, 0x402, 0x403, 0x404], U, "Written from the rules; nobody has used it on the chain yet."),
    t(G_OTHER, "🌊", "Waves", &[0x501, 0x502, 0x503, 0x504], U, "Written from the rules; nobody has used it on the chain yet."),
    t(G_OTHER, "⏯️", "Pause or resume a wave", &[0x601, 0x602], N, "Not worked out yet."),
    t(G_OTHER, "📂", "Open or create a decision", &[0x603, 0x610], N, "Not worked out yet."),
    t(G_OTHER, "📤", "Put in a submission", &[0x604], C, ""),
    t(G_OTHER, "📥", "Withdraw a submission", &[0x605], C, ""),
    t(G_OTHER, "🗳️", "Vote", &[0x606], C, ""),
    t(G_OTHER, "📊", "Polls", &[0x607, 0x608], U, "Written from the rules; nobody has used it on the chain yet."),
    t(G_OTHER, "💰", "Pay out after a decision", &[0x609, 0x60a], U, "Stops at a rule we have not worked out."),
    t(G_OTHER, "🗄️", "Archive a decision", &[0x611], N, "Not worked out yet."),
    t(G_OTHER, "💵", "Payout and award settings", &[0x902, 0x904, 0x905], U, "Written from the rules; nobody has used it on the chain yet."),
    t(G_OTHER, "🛡️", "Validator duties", &[0xc01, 0xc02, 0xc03, 0xc04], N, "Not worked out yet."),
    t(G_OTHER, "🔄", "Schedule or cancel a network upgrade", &[0xe01, 0xe02], N, "Not worked out yet."),
];

/// Name, icon and the entry an op code is shown under in a block's list. `None`: not a code we know.
pub fn lookup(op: u16) -> Option<&'static TxType> {
    TYPES.iter().find(|x| x.counted_under.is_none() && x.ops.contains(&op))
}

pub fn unknown_name(op: u16) -> String {
    match registry().iter().find(|r| r.code == op) {
        Some(r) if !crate::rule19::ops::with_fields(op).is_empty() => format!("{} (0x{op:x}, {})", r.name, crate::rule19::ops::STATUS_TEXT.to_lowercase()),
        Some(r) => format!("{} (0x{op:x}, not modelled yet)", r.name),
        None => format!("Unknown type 0x{op:x}"),
    }
}

/// One (op code, version) pair of the rule-19 operation registry: the official validator 0.31.18's list of 213 pairs on 199 codes (spec TX-CATALOG 13.2).
/// Known by name and first rule only: the body layout, the handler and the per-op work are NOT modelled (the Watcher skips such a transaction and counts it as "work unknown").
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegOp {
    pub code: u16,
    pub version: u16,
    pub name: String,
    pub first_rule: u32,
    pub group: String,
}

pub const REGISTRY_JSON: &str = include_str!("../data/rule19-ops-registry.json");

/// The 213 pairs, in registry order.
pub fn registry() -> &'static [RegOp] {
    static R: std::sync::OnceLock<Vec<RegOp>> = std::sync::OnceLock::new();
    R.get_or_init(|| {
        let v: Value = serde_json::from_str(REGISTRY_JSON).expect("bundled op registry");
        v["ops"].as_array().expect("ops").iter().map(|o| RegOp {
            code: u16::from_str_radix(o["code"].as_str().expect("code").trim_start_matches("0x"), 16).expect("hex code"),
            version: o["version"].as_u64().expect("version") as u16,
            name: o["name"].as_str().expect("name").to_string(),
            first_rule: o["firstRule"].as_u64().expect("firstRule") as u32,
            group: o["group"].as_str().expect("group").to_string(),
        }).collect()
    })
}

/// The registry entry of a pair. The code AND the version must both match: a known code with another version (0x108 v1, refused from rule 15) is not in the registry.
pub fn registry_op(code: u16, version: u16) -> Option<&'static RegOp> {
    registry().iter().find(|r| r.code == code && r.version == version)
}

/// Is the pair in the registry and open at `rule` (its first rule is not later)? A pair that is in the registry but not yet open is as unknown as one that is not in it.
pub fn registry_op_at_rule(code: u16, version: u16, rule: u32) -> Option<&'static RegOp> {
    registry_op(code, version).filter(|r| r.first_rule <= rule)
}

/// `0x0a01 v1` (the key `compat::tx_type_key` gives) -> (code, version).
pub fn parse_type_key(key: &str) -> Option<(u16, u16)> {
    let (c, v) = key.split_once(" v")?;
    Some((u16::from_str_radix(c.trim().strip_prefix("0x")?, 16).ok()?, v.trim().parse().ok()?))
}
pub const UNKNOWN_ICON: &str = "❓";

/// `GET /api/txtypes`: the whole list, with how many of each were seen in the block bodies this computer holds (`seen`: op code -> count).
pub fn types_json(seen: &BTreeMap<u16, u64>, blocks_scanned: u64, txs_total: u64, complete: bool) -> Value {
    let count = |x: &TxType| -> Option<u64> {
        if x.counted_under.is_some() || x.ops.is_empty() {
            return None;
        }
        Some(x.ops.iter().map(|o| seen.get(o).copied().unwrap_or(0)).sum())
    };
    let items: Vec<Value> = TYPES
        .iter()
        .map(|x| {
            json!({
                "group": x.group, "icon": x.icon, "name": x.name, "status": x.status.key(), "status_text": x.status.plain(), "note": x.note,
                "codes": x.ops.iter().map(|o| format!("0x{o:x}")).collect::<Vec<_>>(),
                "seen": count(x), "counted_under": x.counted_under,
            })
        })
        .collect();
    let unknown: Vec<Value> = seen
        .iter()
        .filter(|(o, _)| !TYPES.iter().any(|x| x.ops.contains(o)))
        .map(|(o, n)| {
            let mut v = json!({"icon": UNKNOWN_ICON, "name": unknown_name(*o), "code": format!("0x{o:x}"), "seen": n});
            add_fields(&mut v, *o);
            v
        })
        .collect();
    // the ops of rules 15..19 (and older ones) whose field list is known and that have no entry of their own above
    let fields_known: Vec<Value> = {
        let mut codes: Vec<u16> = crate::rule19::ops::ops().iter().filter(|o| !o.variants.is_empty()).map(|o| o.code).filter(|c| lookup(*c).is_none()).collect();
        codes.sort_unstable();
        codes.dedup();
        codes
            .into_iter()
            .map(|c| {
                let mut v = json!({"icon": UNKNOWN_ICON, "name": unknown_name(c), "code": format!("0x{c:x}"), "seen": seen.get(&c).copied().unwrap_or(0)});
                add_fields(&mut v, c);
                v
            })
            .collect()
    };
    let mut groups: Vec<&str> = vec![];
    for x in TYPES {
        if !groups.contains(&x.group) {
            groups.push(x.group);
        }
    }
    let n = |s: Status| TYPES.iter().filter(|x| x.status == s).count();
    json!({
        "groups": groups, "types": items, "unknown": unknown,
        "fields_known": fields_known,
        "totals": {"checked": n(Status::Checked), "understood": n(Status::Understood), "not_yet": n(Status::NotYet), "all": TYPES.len(), "fields_known": fields_known.len()},
        "blocks_scanned": blocks_scanned, "transactions_seen": txs_total, "scan_complete": complete,
        "legend": {"checked": Status::Checked.plain(), "understood": Status::Understood.plain(), "not_yet": Status::NotYet.plain(), "fields_known": crate::rule19::ops::STATUS_TEXT},
    })
}

/// Plain-words descriptions of the kinds of transaction, from the spec thread's table (`data/tx-descriptions.json`).
///
/// HOOK: the file is `{"descriptions": {"0x0901": "Sends money from one wallet to another.", "0x0901 v1": "..."}}`; a key is an op code (all its versions)
/// or `"0xCODE vVERSION"` (that pair only, wins over the code). An array of `{"code","version"(optional),"description"}` objects is accepted as well.
/// While the file holds no entries the `/types` page shows names only. When the spec repository publishes its table (a file like
/// `spec/data/tx-descriptions*.json` in eduardocruz/6529-validator-binary), copy it to `data/tx-descriptions.json`: nothing else needs to change.
pub const DESCRIPTIONS_JSON: &str = include_str!("../data/tx-descriptions.json");

fn descriptions_from(text: &str) -> BTreeMap<String, String> {
    let mut m = BTreeMap::new();
    let Ok(v) = serde_json::from_str::<Value>(text) else { return m };
    let norm = |k: &str| -> Option<String> {
        let (c, ver) = match k.split_once(" v") {
            Some((c, ver)) => (c, Some(ver.trim().parse::<u16>().ok()?)),
            None => (k, None),
        };
        let code = u16::from_str_radix(c.trim().trim_start_matches("0x"), 16).ok()?;
        Some(match ver {
            Some(ver) => format!("0x{code:x} v{ver}"),
            None => format!("0x{code:x}"),
        })
    };
    match &v["descriptions"] {
        Value::Object(o) => {
            for (k, d) in o {
                if let (Some(k), Some(d)) = (norm(k), d.as_str().map(str::trim).filter(|d| !d.is_empty())) {
                    m.insert(k, d.to_string());
                }
            }
        }
        Value::Array(a) => {
            for e in a {
                let (Some(c), Some(d)) = (e["code"].as_str(), e["description"].as_str().map(str::trim).filter(|d| !d.is_empty())) else { continue };
                let key = match e["version"].as_u64() {
                    Some(ver) => format!("{c} v{ver}"),
                    None => c.to_string(),
                };
                if let Some(k) = norm(&key) {
                    m.insert(k, d.to_string());
                }
            }
        }
        _ => {}
    }
    m
}

pub fn descriptions() -> &'static BTreeMap<String, String> {
    static D: std::sync::OnceLock<BTreeMap<String, String>> = std::sync::OnceLock::new();
    D.get_or_init(|| descriptions_from(DESCRIPTIONS_JSON))
}

fn description_for(table: &BTreeMap<String, String>, pairs: &[(u16, u16)]) -> Option<String> {
    pairs.iter().find_map(|(c, v)| table.get(&format!("0x{c:x} v{v}")).or_else(|| table.get(&format!("0x{c:x}")))).cloned()
}

/// `BATCH_TRANSFER` -> `Batch transfer`.
pub fn humanize(name: &str) -> String {
    let s = name.replace('_', " ").to_lowercase();
    let mut c = s.chars();
    match c.next() {
        Some(f) => f.to_uppercase().collect::<String>() + c.as_str(),
        None => s,
    }
}

/// The note of a table entry, made consistent with the count. "Nobody has used it on the chain yet" and "none seen yet" are only said when nothing was seen
/// (or nothing was counted); once `seen` is above 0 the words are replaced, so a page never says "seen 2 times" and "nobody has used it" together.
pub fn note_for(note: &str, seen: Option<u64>) -> String {
    if seen.unwrap_or(0) == 0 {
        return note.to_string();
    }
    note.replace("Nobody has used it on the chain yet", "It has been seen on the chain, but no real example is reproduced yet")
        .replace("nobody has used it on the chain yet", "it has been seen on the chain, but no real example is reproduced yet")
        .replace("; none seen yet", "")
        .replace("None seen yet.", "")
        .trim()
        .to_string()
}

/// `GET /api/typespage`: every kind of transaction grouped for the `/types` page. The rows of `TYPES` (what we know and how well) are merged with the
/// 213 (code, version) pairs of the rule-19 registry and their field lists: a pair whose code has a row keeps that row (its `pairs` lists the registry
/// pairs), every other code gets a row of its own in its registry group, named from the registry and with the status "Field list known, not verified"
/// or "Not understood yet". Descriptions come from `data/tx-descriptions.json` (see `DESCRIPTIONS_JSON`); without one the row has only a name.
pub fn types_page_json(seen: &BTreeMap<u16, u64>, blocks_scanned: u64, scan_complete: bool) -> Value {
    types_page_with(seen, blocks_scanned, scan_complete, descriptions())
}

pub fn types_page_with(seen: &BTreeMap<u16, u64>, blocks_scanned: u64, scan_complete: bool, desc: &BTreeMap<String, String>) -> Value {
    let reg = registry();
    let pairs_of = |ops: &[u16]| -> Vec<(u16, u16)> { reg.iter().filter(|r| ops.contains(&r.code)).map(|r| (r.code, r.version)).collect() };
    let key = |p: &[(u16, u16)]| -> Vec<String> { p.iter().map(|(c, v)| format!("0x{c:x} v{v}")).collect() };
    let mut rows: Vec<(String, Value, &'static str)> = vec![]; // (group, row, status key)
    for x in TYPES {
        let count = if x.counted_under.is_some() || x.ops.is_empty() { None } else { Some(x.ops.iter().map(|o| seen.get(o).copied().unwrap_or(0)).sum::<u64>()) };
        let pairs = if x.counted_under.is_some() { vec![] } else { pairs_of(x.ops) };
        let all_pairs = pairs_of(x.ops);
        rows.push((
            x.group.to_string(),
            json!({
                "group": x.group, "icon": x.icon, "name": x.name, "status": x.status.key(), "status_text": x.status.plain(),
                "description": description_for(desc, &all_pairs.iter().copied().chain(x.ops.iter().map(|o| (*o, 0))).collect::<Vec<_>>()),
                "note": note_for(x.note, count),
                "codes": x.ops.iter().map(|o| format!("0x{o:x}")).collect::<Vec<_>>(), "pairs": key(&pairs),
                "seen": count, "counted_under": x.counted_under,
            }),
            x.status.key(),
        ));
    }
    let mut done: std::collections::BTreeSet<u16> = Default::default();
    for r in reg {
        if lookup(r.code).is_some() || !done.insert(r.code) {
            continue;
        }
        let pairs = pairs_of(&[r.code]);
        let known = !crate::rule19::ops::with_fields(r.code).is_empty();
        let (st, text) = if known { ("fields_known", crate::rule19::ops::STATUS_TEXT) } else { ("not_yet", Status::NotYet.plain()) };
        let n = seen.get(&r.code).copied().unwrap_or(0);
        rows.push((
            r.group.clone(),
            json!({
                "group": r.group, "icon": UNKNOWN_ICON, "name": humanize(&r.name), "status": st, "status_text": text,
                "description": description_for(desc, &pairs),
                "note": if known { "Only the list of fields is known. What it does to the ledger is not worked out." } else { "Only its name is known." },
                "codes": [format!("0x{:x}", r.code)], "pairs": key(&pairs), "seen": n, "counted_under": Value::Null,
                "registry_name": r.name,
            }),
            st,
        ));
    }
    let mut order: Vec<String> = vec![];
    for (g, _, _) in &rows {
        if !order.contains(g) {
            order.push(g.clone());
        }
    }
    let mut pair_total = 0;
    let groups: Vec<Value> = order
        .iter()
        .map(|g| {
            let mine: Vec<&(String, Value, &str)> = rows.iter().filter(|r| &r.0 == g).collect();
            let c = |k: &str| mine.iter().filter(|r| r.2 == k).count();
            pair_total += mine.iter().map(|r| r.1["pairs"].as_array().map_or(0, |a| a.len())).sum::<usize>();
            json!({
                "name": g, "count": mine.len(),
                "counts": {"checked": c("checked"), "understood": c("understood"), "not_yet": c("not_yet"), "fields_known": c("fields_known")},
                "items": mine.iter().map(|r| r.1.clone()).collect::<Vec<_>>(),
            })
        })
        .collect();
    let described = rows.iter().filter(|r| !r.1["description"].is_null()).count();
    json!({
        "groups": groups,
        "totals": {"kinds": rows.len(), "pairs": pair_total, "codes": reg.iter().map(|r| r.code).collect::<std::collections::BTreeSet<_>>().len(), "described": described},
        "descriptions_available": !desc.is_empty(),
        "blocks_scanned": blocks_scanned, "scan_complete": scan_complete,
        "legend": {"checked": Status::Checked.plain(), "understood": Status::Understood.plain(), "not_yet": Status::NotYet.plain(), "fields_known": crate::rule19::ops::STATUS_TEXT},
    })
}

/// For an op code that has no entry in `TYPES` but a known field list (rules 15..19, `rule19::ops`): the status `fields_known` ("Field list known, not verified",
/// distinct from "Not understood yet"), the field names of each version and the type hash. Nothing is said about what the op does.
fn add_fields(v: &mut Value, code: u16) {
    if let (Some(f), Some(m)) = (crate::rule19::ops::fields_json(code), v.as_object_mut()) {
        for k in ["status", "status_text", "versions", "area"] {
            m.insert(k.to_string(), f[k].clone());
        }
        m.insert("fields".into(), f["versions"][0]["fields"].clone());
    }
}

/// What one block holds, in plain words. `counts`: op code -> how many; `None` when the Watcher does not hold the block's contents.
pub fn block_json(height: u64, counts: Option<&BTreeMap<u16, u32>>, unreadable: u32) -> Value {
    let Some(counts) = counts else {
        return json!({"height": height, "available": false, "total": 0, "types": [], "plain": "We don't have this block's contents on this computer yet."});
    };
    let mut types: Vec<Value> = counts
        .iter()
        .map(|(o, n)| match lookup(*o) {
            Some(x) => json!({"code": format!("0x{o:x}"), "icon": x.icon, "name": x.name, "count": n, "status": x.status.key(), "status_text": x.status.plain()}),
            None => {
                let mut v = json!({"code": format!("0x{o:x}"), "icon": UNKNOWN_ICON, "name": unknown_name(*o), "count": n});
                add_fields(&mut v, *o);
                v
            }
        })
        .collect();
    if unreadable > 0 {
        types.push(json!({"code": null, "icon": UNKNOWN_ICON, "name": "Unknown type (could not be read)", "count": unreadable}));
    }
    let total: u32 = counts.values().sum::<u32>() + unreadable;
    let plain = if total == 0 { "No transactions in this block.".to_string() } else { format!("{total} transaction{} in this block.", if total == 1 { "" } else { "s" }) };
    json!({"height": height, "available": true, "total": total, "types": types, "plain": plain})
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_rule_19_registry_has_213_pairs_on_199_codes_and_is_checked_by_code_and_version() {
        let r = registry();
        assert_eq!(r.len(), 213);
        assert_eq!(r.iter().map(|x| x.code).collect::<std::collections::BTreeSet<_>>().len(), 199);
        assert_eq!(r.iter().filter(|x| x.first_rule == 19).count(), 90);
        assert_eq!(r.iter().map(|x| (x.code, x.version)).collect::<std::collections::BTreeSet<_>>().len(), 213, "no pair twice");
        assert_eq!(registry_op(0x909, 1).map(|x| x.name.as_str()), Some("BATCH_TRANSFER"));
        assert_eq!(registry_op(0x1504, 1).map(|x| (x.first_rule, x.group.as_str())), Some((19, "Liquidity pools")));
        // version matters: 0x108 v1 (proposals of rules 10 to 14) is not in the rule-19 list, v2 is
        assert!(registry_op(0x108, 1).is_none());
        assert_eq!(registry_op(0x108, 2).map(|x| x.first_rule), Some(15));
        assert!(registry_op_at_rule(0x1504, 1, 18).is_none() && registry_op_at_rule(0x1504, 1, 19).is_some());
        assert!(registry_op(0xffff, 1).is_none());
        assert_eq!(parse_type_key("0x1504 v1"), Some((0x1504, 1)));
        assert_eq!(parse_type_key("garbage"), None);
        assert!(unknown_name(0x1504).contains("POOL_SWAP") && unknown_name(0xfff0).starts_with("Unknown type"));
    }

    #[test]
    fn every_op_of_the_schema_that_the_coverage_page_names_has_a_plain_name() {
        let cov = include_str!("../docs/TX-COVERAGE.md");
        let sj: Value = serde_json::from_str(crate::opschema::SCHEMA_JSON).unwrap();
        let schema: std::collections::BTreeSet<u16> = sj["ops"].as_array().unwrap().iter().map(|o| o["id"].as_u64().unwrap() as u16).collect();
        // every `0x...` of 3 or 4 hex digits in the coverage page that is an op of the schema
        let mut named = std::collections::BTreeSet::new();
        let b = cov.as_bytes();
        let mut i = 0;
        while i + 2 < b.len() {
            if &b[i..i + 2] == b"0x" {
                let mut j = i + 2;
                while j < b.len() && b[j].is_ascii_hexdigit() {
                    j += 1;
                }
                if (3..=4).contains(&(j - i - 2)) {
                    if let Ok(v) = u16::from_str_radix(&cov[i + 2..j], 16) {
                        if schema.contains(&v) {
                            named.insert(v);
                        }
                    }
                }
                i = j;
            } else {
                i += 1;
            }
        }
        assert!(named.len() > 20, "the coverage page should name many ops, found {}", named.len());
        for op in &named {
            let x = lookup(*op).unwrap_or_else(|| panic!("op 0x{op:x} is in TX-COVERAGE.md and the op schema but has no entry in TYPES"));
            assert!(!x.name.is_empty() && !x.icon.is_empty());
        }
        // the whole schema, not only what the page names
        for op in &schema {
            assert!(lookup(*op).is_some(), "op 0x{op:x} of testdata/op-schema.json has no entry in TYPES");
        }
        // ops that are on the coverage page but not in the schema (they cannot be read yet); 0x112 sits with 0x110 under "Leave the identity"
        assert!(lookup(0x112).is_some());
        for op in [0x122, 0x123, 0x124, 0x130, 0x140, 0x801, 0x802, 0x803, 0x804, 0x1004, 0x1005, 0x1009, 0x0b01, 0x0b02, 0x0b03, 0x0b04, 0x0b05, 0xa01, 0xa02] {
            assert_eq!(lookup(op).unwrap().status, Status::NotYet, "0x{op:x}");
        }
    }

    #[test]
    fn names_are_unique_codes_are_not_double_counted_and_shared_entries_point_at_a_real_one() {
        let mut names = std::collections::BTreeSet::new();
        for x in TYPES {
            assert!(names.insert(x.name), "duplicate name {}", x.name);
            assert!(!x.name.contains("0x") && !x.icon.is_empty());
            if let Some(u) = x.counted_under {
                let target = TYPES.iter().find(|y| y.name == u).unwrap_or_else(|| panic!("{} is counted under a missing entry {u}", x.name));
                assert!(target.counted_under.is_none(), "{u} must hold its own count");
                assert!(x.ops.iter().all(|o| lookup(*o).is_some()), "{} uses a code nobody counts", x.name);
                let _ = target;
            }
        }
        // each op code is counted on exactly one entry
        for x in TYPES.iter().filter(|x| x.counted_under.is_none()) {
            for o in x.ops {
                let owners = TYPES.iter().filter(|y| y.counted_under.is_none() && y.ops.contains(o)).count();
                assert_eq!(owners, 1, "op 0x{o:x} is counted on {owners} entries");
            }
        }
    }

    #[test]
    fn the_four_official_pages_words_are_there_with_the_right_status() {
        let st = |n: &str| TYPES.iter().find(|x| x.name == n).unwrap_or_else(|| panic!("missing {n}")).status;
        for n in ["Send", "Claim or change a handle", "Add a wallet", "Add a delegation", "Revoke a delegation", "Give REP or NIC", "Add or change a detail"] {
            assert_eq!(st(n), Status::Checked, "{n}");
        }
        for n in ["Claim transfers", "Remove a detail", "Merge two identities", "Shared wallets", "Create a shared wallet", "Signing rules", "Daily limit", "Recovery contacts", "Devices"] {
            assert_eq!(st(n), Status::Understood, "{n}");
        }
        for n in ["Hold a payment", "Put up a prize", "Act on an escrow", "Pay others' fees", "Your sponsorships", "Finish a merge", "Release the handle", "Lend TDH", "Sign a request", "Lock", "Pay", "Become an AI provider"] {
            assert_eq!(st(n), Status::NotYet, "{n}");
        }
        assert_eq!(lookup(0x901).unwrap().name, "Send");
        assert_eq!(lookup(0x105).unwrap().name, "Signing rules");
        assert_eq!(lookup(0x120).unwrap().name, "Add a delegation");
        assert!(lookup(0x7777).is_none());
    }

    #[test]
    fn the_list_json_counts_by_op_code_once_and_names_unknown_codes() {
        let mut seen = BTreeMap::new();
        seen.insert(0x901u16, 5u64);
        seen.insert(0x105, 2);
        seen.insert(0x7777, 3);
        let v = types_json(&seen, 10, 10, true);
        let find = |n: &str| v["types"].as_array().unwrap().iter().find(|x| x["name"] == n).unwrap().clone();
        assert_eq!(find("Send")["seen"], 5);
        assert_eq!(find("Pay")["seen"], Value::Null);
        assert_eq!(find("Pay")["counted_under"], "Send");
        assert_eq!(find("Signing rules")["seen"], 2);
        assert_eq!(find("Hold a payment")["seen"], 0);
        assert_eq!(find("Put up a prize")["seen"], Value::Null);
        assert_eq!(find("Put up a prize")["counted_under"], "Hold a payment");
        assert_eq!(find("Post a signed key list")["counted_under"], "Publish serving keys");
        assert_eq!(find("Vote")["seen"], 0);
        assert_eq!(v["unknown"][0]["name"], "Unknown type 0x7777");
        assert_eq!(v["totals"]["all"], TYPES.len());
        assert_eq!(find("Send")["status_text"], "The Watcher checks this");
    }

    #[test]
    fn the_block_json_has_the_three_plain_cases() {
        assert_eq!(block_json(7, None, 0)["plain"], "We don't have this block's contents on this computer yet.");
        assert_eq!(block_json(7, None, 0)["available"], false);
        let empty = BTreeMap::new();
        let v = block_json(7, Some(&empty), 0);
        assert_eq!((v["available"].clone(), v["plain"].clone(), v["total"].clone()), (true.into(), "No transactions in this block.".into(), 0.into()));
        let mut c = BTreeMap::new();
        c.insert(0x901u16, 2u32);
        c.insert(0x6666, 1);
        let v = block_json(7, Some(&c), 0);
        assert_eq!(v["total"], 3);
        assert_eq!(v["types"][0]["name"], "Send");
        assert_eq!(v["types"][1]["name"], "Unknown type 0x6666");
        assert!(v["types"][1].get("status").is_none());
        assert_eq!(v["types"][0]["status"], "checked");
    }

    #[test]
    fn rule_19_ops_show_as_field_list_known_with_their_field_names_not_as_not_understood() {
        // 0x1504 POOL_SWAP has no entry in TYPES: it shows its field names under its own status
        assert!(lookup(0x1504).is_none());
        let mut c = BTreeMap::new();
        c.insert(0x1504u16, 2u32);
        c.insert(0x1009, 1); // has its own entry (and no type string in the data): unchanged
        c.insert(0x901, 1);
        let v = block_json(9, Some(&c), 0);
        let t = v["types"].as_array().unwrap();
        let pool = t.iter().find(|x| x["code"] == "0x1504").unwrap();
        assert_eq!(pool["status"], "fields_known");
        assert_eq!(pool["status_text"], "Field list known, not verified");
        assert!(pool["name"].as_str().unwrap().contains("POOL_SWAP") && pool["name"].as_str().unwrap().contains("field list known, not verified"));
        assert!(pool["fields"].as_array().unwrap().len() > 2);
        assert_ne!(pool["status"], "not_yet");
        let no = t.iter().find(|x| x["code"] == "0x1009").unwrap();
        assert_eq!((no["name"].clone(), no["status"].clone()), ("Publish serving keys".into(), "not_yet".into()));
        // the list endpoint names them too and keeps the three old totals
        let l = types_json(&BTreeMap::new(), 0, 0, true);
        assert!(l["totals"]["fields_known"].as_u64().unwrap() > 100);
        assert_eq!(l["totals"]["all"], TYPES.len());
        assert!(l["fields_known"].as_array().unwrap().iter().any(|x| x["code"] == "0x1504" && x["status"] == "fields_known"));
        assert!(!l["fields_known"].as_array().unwrap().iter().any(|x| x["code"] == "0x901"));
    }

    fn page_items(v: &Value) -> Vec<Value> {
        v["groups"].as_array().unwrap().iter().flat_map(|g| g["items"].as_array().unwrap().clone()).collect()
    }

    #[test]
    fn the_types_page_covers_all_213_pairs_once_and_groups_every_row() {
        let v = types_page_json(&BTreeMap::new(), 0, true);
        let items = page_items(&v);
        let mut pairs: Vec<String> = items.iter().flat_map(|x| x["pairs"].as_array().unwrap().iter().map(|p| p.as_str().unwrap().to_string())).collect();
        pairs.sort();
        let n = pairs.len();
        pairs.dedup();
        assert_eq!((n, pairs.len()), (213, 213), "every registry pair on exactly one row");
        assert_eq!(v["totals"]["pairs"], 213);
        assert_eq!(v["totals"]["codes"], 199);
        assert!(v["totals"]["kinds"].as_u64().unwrap() > TYPES.len() as u64, "more than the 61 table rows");
        // each group holds its rows, with a count, and each row has an icon, a name and a status
        for g in v["groups"].as_array().unwrap() {
            assert_eq!(g["count"].as_u64().unwrap() as usize, g["items"].as_array().unwrap().len());
            assert!(!g["name"].as_str().unwrap().is_empty());
        }
        for x in &items {
            assert!(!x["icon"].as_str().unwrap().is_empty() && !x["name"].as_str().unwrap().is_empty() && !x["status_text"].as_str().unwrap().is_empty(), "{x}");
        }
        assert!(v["groups"].as_array().unwrap().iter().any(|g| g["name"] == "Money"));
        assert!(v["groups"].as_array().unwrap().iter().any(|g| g["name"] == "Identity"));
        // a registry-only code is named from the registry and shows its field-list status
        let pool = items.iter().find(|x| x["codes"][0] == "0x1504").unwrap();
        assert_eq!(pool["name"], "Pool swap");
        assert_eq!(pool["group"], "Liquidity pools");
        // a table row keeps its own words and gets its registry pair(s)
        let send = items.iter().find(|x| x["name"] == "Send").unwrap();
        assert_eq!(send["status"], "checked");
        assert!(send["pairs"].as_array().unwrap().iter().any(|p| p == "0x901 v1"));
    }

    #[test]
    fn a_kind_seen_on_the_chain_is_never_also_said_to_be_unused() {
        let mut seen = BTreeMap::new();
        seen.insert(0x903u16, 2u64);
        let items = page_items(&types_page_json(&seen, 100, true));
        let claim = items.iter().find(|x| x["name"] == "Claim transfers").unwrap();
        assert_eq!(claim["seen"], 2);
        let note = claim["note"].as_str().unwrap();
        assert!(!note.contains("nobody has used it") && !note.to_lowercase().contains("none seen"), "{note}");
        assert!(note.contains("has been seen on the chain"), "{note}");
        // seen 0 and unknown (no blocks counted) keep the old words
        for s in [BTreeMap::new(), BTreeMap::from([(0x903u16, 0u64)])] {
            let items = page_items(&types_page_json(&s, 100, true));
            let claim = items.iter().find(|x| x["name"] == "Claim transfers").unwrap();
            assert!(claim["note"].as_str().unwrap().contains("nobody has used it on the chain yet"));
        }
        assert_eq!(note_for("None seen yet.", Some(3)), "");
        assert_eq!(note_for("Open on the chain since 4 December; none seen yet.", Some(1)), "Open on the chain since 4 December.");
        assert_eq!(note_for("None seen yet.", Some(0)), "None seen yet.");
        assert_eq!(note_for("None seen yet.", None), "None seen yet.");
        // no table note says "nobody has used it" in a way note_for cannot undo
        for x in TYPES {
            let n = note_for(x.note, Some(5)).to_lowercase();
            assert!(!n.contains("nobody has used") && !n.contains("none seen"), "{}: {n}", x.name);
        }
    }

    #[test]
    fn descriptions_come_from_the_data_file_and_names_only_show_when_there_are_none() {
        // the bundled table is empty today: names only
        assert!(types_page_json(&BTreeMap::new(), 0, true)["descriptions_available"] == descriptions().is_empty().then_some(false).unwrap_or(true));
        // a filled table (map form: code or pair; array form) is merged: the pair wins over the code
        let d = descriptions_from(r#"{"descriptions":{"0x0901":"Sends money.","0x1504 v1":"Swaps in a pool."},"x":1}"#);
        let v = types_page_with(&BTreeMap::new(), 0, true, &d);
        let items = page_items(&v);
        assert_eq!(items.iter().find(|x| x["name"] == "Send").unwrap()["description"], "Sends money.");
        assert_eq!(items.iter().find(|x| x["name"] == "Pool swap").unwrap()["description"], "Swaps in a pool.");
        assert!(items.iter().find(|x| x["name"] == "Vote").unwrap()["description"].is_null());
        assert_eq!(v["descriptions_available"], true);
        let a = descriptions_from(r#"{"descriptions":[{"code":"0x0901","version":1,"description":"A"},{"code":"0x606","description":" "}]}"#);
        assert_eq!(a.get("0x901 v1").map(String::as_str), Some("A"));
        assert_eq!(a.len(), 1, "an empty description is ignored");
        assert!(descriptions_from("not json").is_empty());
        assert_eq!(humanize("BATCH_TRANSFER"), "Batch transfer");
    }
}
