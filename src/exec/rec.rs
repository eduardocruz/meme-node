//! Record codec and typed records for the op handlers (spec OPS-HANDLERS-1xx section 1, 4xx-9xx section 9.1/10.1).
//! Key = tag hi,lo || key fields; value = tag hi,lo || 00 01 || fields; big-endian ints, strings/bytes/sets/lists = u32 length/count,
//! opt = presence byte [BIN, widths verified on exported records for 40 families; string/set widths INF].
use crate::hash::B32;

pub type Addr = [u8; 20];
pub const Z32: B32 = [0u8; 32];

pub fn addr_word(a: &Addr) -> B32 {
    let mut w = [0u8; 32];
    w[12..].copy_from_slice(a);
    w
}
/// `word_address`: an address word has its top 12 bytes zero.
pub fn word_addr(w: &B32) -> Option<Addr> {
    if w[..12].iter().all(|b| *b == 0) { Some(w[12..].try_into().unwrap()) } else { None }
}
pub fn key(tag: u16, parts: &[&[u8]]) -> Vec<u8> {
    let mut k = tag.to_be_bytes().to_vec();
    for p in parts {
        k.extend_from_slice(p);
    }
    k
}

#[derive(Default, Clone)]
pub struct W(pub Vec<u8>);
impl W {
    /// Value writer with the 4-byte header `tag || 0001`.
    pub fn rec(tag: u16) -> W {
        let mut v = tag.to_be_bytes().to_vec();
        v.extend_from_slice(&[0, 1]);
        W(v)
    }
    pub fn u8(mut self, x: u8) -> W { self.0.push(x); self }
    pub fn u16(mut self, x: u16) -> W { self.0.extend_from_slice(&x.to_be_bytes()); self }
    pub fn u32(mut self, x: u32) -> W { self.0.extend_from_slice(&x.to_be_bytes()); self }
    pub fn u64(mut self, x: u64) -> W { self.0.extend_from_slice(&x.to_be_bytes()); self }
    pub fn u128(mut self, x: u128) -> W { self.0.extend_from_slice(&x.to_be_bytes()); self }
    pub fn raw(mut self, x: &[u8]) -> W { self.0.extend_from_slice(x); self }
    pub fn bytes(self, x: &[u8]) -> W { let n = x.len() as u32; self.u32(n).raw(x) }
    pub fn opt32(self, x: &Option<B32>) -> W { match x { None => self.u8(0), Some(b) => self.u8(1).raw(b) } }
    pub fn done(self) -> Vec<u8> { self.0 }
}

pub struct Rd<'a> {
    b: &'a [u8],
    p: usize,
}
impl<'a> Rd<'a> {
    /// Reader over a value, skipping the 4-byte header.
    pub fn val(v: &'a [u8]) -> Option<Rd<'a>> {
        if v.len() < 4 { None } else { Some(Rd { b: v, p: 4 }) }
    }
    pub fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.p + n > self.b.len() { return None; }
        let s = &self.b[self.p..self.p + n];
        self.p += n;
        Some(s)
    }
    pub fn u8(&mut self) -> Option<u8> { Some(self.take(1)?[0]) }
    pub fn left(&self) -> usize { self.b.len() - self.p }
    pub fn u16(&mut self) -> Option<u16> { Some(u16::from_be_bytes(self.take(2)?.try_into().ok()?)) }
    pub fn u32(&mut self) -> Option<u32> { Some(u32::from_be_bytes(self.take(4)?.try_into().ok()?)) }
    pub fn u64(&mut self) -> Option<u64> { Some(u64::from_be_bytes(self.take(8)?.try_into().ok()?)) }
    pub fn u128(&mut self) -> Option<u128> { Some(u128::from_be_bytes(self.take(16)?.try_into().ok()?)) }
    pub fn b32(&mut self) -> Option<B32> { self.take(32)?.try_into().ok() }
    pub fn addr(&mut self) -> Option<Addr> { self.take(20)?.try_into().ok() }
    pub fn bytes(&mut self) -> Option<Vec<u8>> { let n = self.u32()? as usize; Some(self.take(n)?.to_vec()) }
    pub fn opt32(&mut self) -> Option<Option<B32>> { match self.u8()? { 0 => Some(None), 1 => Some(Some(self.b32()?)), _ => None } }
}

/// 0101 Principal. status: 1 active, 2 held [INF].
#[derive(Clone, Debug, PartialEq)]
pub struct Principal {
    pub kind: u8,
    pub status: u8,
    pub created_height: u64,
    pub anchor: Addr,
    pub handle: String,
    pub nonce_floor: u64,
    pub session_keys: u16,
    pub grants: u16,
    pub wallets: u8,
    pub reconcile_day: u32,
    pub merged_into: Option<B32>,
    pub merged_from: Vec<B32>,
}
impl Principal {
    pub fn new(kind: u8, height: u64, anchor: Addr, handle: &str) -> Principal {
        Principal { kind, status: 1, created_height: height, anchor, handle: handle.into(), nonce_floor: 0, session_keys: 0, grants: 0, wallets: 0, reconcile_day: 0, merged_into: None, merged_from: vec![] }
    }
    pub fn enc(&self) -> Vec<u8> {
        let mut w = W::rec(0x0101).u8(self.kind).u8(self.status).u64(self.created_height).raw(&self.anchor).bytes(self.handle.as_bytes()).u64(self.nonce_floor).u16(self.session_keys).u16(self.grants).u8(self.wallets).u32(self.reconcile_day).opt32(&self.merged_into).u32(self.merged_from.len() as u32);
        for m in &self.merged_from { w = w.raw(m); }
        w.done()
    }
    pub fn dec(v: &[u8]) -> Option<Principal> {
        let mut r = Rd::val(v)?;
        let (kind, status, created_height, anchor) = (r.u8()?, r.u8()?, r.u64()?, r.addr()?);
        let handle = String::from_utf8(r.bytes()?).ok()?;
        let (nonce_floor, session_keys, grants, wallets, reconcile_day) = (r.u64()?, r.u16()?, r.u16()?, r.u8()?, r.u32()?);
        let merged_into = r.opt32()?;
        let n = r.u32()?;
        let mut merged_from = vec![];
        for _ in 0..n { merged_from.push(r.b32()?); }
        Some(Principal { kind, status, created_height, anchor, handle, nonce_floor, session_keys, grants, wallets, reconcile_day, merged_into, merged_from })
    }
}

/// 0102 AddressBinding.
#[derive(Clone, Debug, PartialEq)]
pub struct Binding { pub principal: B32, pub via: u8, pub cid: B32, pub bound_cycle: u32, pub index: u8 }
impl Binding {
    pub fn enc(&self) -> Vec<u8> { W::rec(0x0102).raw(&self.principal).u8(self.via).raw(&self.cid).u32(self.bound_cycle).u8(self.index).done() }
    pub fn dec(v: &[u8]) -> Option<Binding> {
        let mut r = Rd::val(v)?;
        Some(Binding { principal: r.b32()?, via: r.u8()?, cid: r.b32()?, bound_cycle: r.u32()?, index: r.u8()? })
    }
}

/// 0104 Profile.
#[derive(Clone, Debug, PartialEq)]
pub struct Profile { pub version: u32, pub doc: Vec<u8>, pub updated: u64 }
impl Profile {
    pub fn enc(&self) -> Vec<u8> { W::rec(0x0104).u32(self.version).bytes(&self.doc).u64(self.updated).done() }
    pub fn dec(v: &[u8]) -> Option<Profile> { let mut r = Rd::val(v)?; Some(Profile { version: r.u32()?, doc: r.bytes()?, updated: r.u64()? }) }
}

/// 0105 Handle. status 1 taken, 2 reserved.
#[derive(Clone, Debug, PartialEq)]
pub struct Handle { pub principal: B32, pub status: u8, pub since: u64, pub reserved_until: u64 }
impl Handle {
    pub fn enc(&self) -> Vec<u8> { W::rec(0x0105).raw(&self.principal).u8(self.status).u64(self.since).u64(self.reserved_until).done() }
    pub fn dec(v: &[u8]) -> Option<Handle> { let mut r = Rd::val(v)?; Some(Handle { principal: r.b32()?, status: r.u8()?, since: r.u64()?, reserved_until: r.u64()? }) }
}

/// 0110 Hold.
#[derive(Clone, Debug, PartialEq)]
pub struct Hold { pub held_day: u32, pub senior_at_hold: u16, pub keep_ends_ms: u64, pub contested: u8, pub seniors: Vec<Addr> }
impl Hold {
    pub fn enc(&self) -> Vec<u8> {
        let mut w = W::rec(0x0110).u32(self.held_day).u16(self.senior_at_hold).u64(self.keep_ends_ms).u8(self.contested).u32(self.seniors.len() as u32);
        for a in &self.seniors { w = w.raw(a); }
        w.done()
    }
    pub fn dec(v: &[u8]) -> Option<Hold> {
        let mut r = Rd::val(v)?;
        let (held_day, senior_at_hold, keep_ends_ms, contested) = (r.u32()?, r.u16()?, r.u64()?, r.u8()?);
        let n = r.u32()?;
        let mut seniors = vec![];
        for _ in 0..n { seniors.push(r.addr()?); }
        Some(Hold { held_day, senior_at_hold, keep_ends_ms, contested, seniors })
    }
}

/// 0114 LeftAt.
#[derive(Clone, Debug, PartialEq)]
pub struct LeftAt { pub left_ms: u64, pub from: B32 }
impl LeftAt {
    pub fn enc(&self) -> Vec<u8> { W::rec(0x0114).u64(self.left_ms).raw(&self.from).done() }
    pub fn dec(v: &[u8]) -> Option<LeftAt> { let mut r = Rd::val(v)?; Some(LeftAt { left_ms: r.u64()?, from: r.b32()? }) }
}

/// 0117 MembershipLog (head, changes, wallets).
#[derive(Clone, Debug, PartialEq, Default)]
pub struct Log { pub head: B32, pub changes: u64, pub wallets: u32 }
impl Log {
    pub fn enc(&self) -> Vec<u8> { W::rec(0x0117).raw(&self.head).u64(self.changes).u32(self.wallets).done() }
    pub fn dec(v: &[u8]) -> Option<Log> { let mut r = Rd::val(v)?; Some(Log { head: r.b32()?, changes: r.u64()?, wallets: r.u32()? }) }
}

/// 0109 policy pieces (OPS-WIRE section 4, OPS-HANDLERS-2xx-3xx section 1).
#[derive(Clone, Debug, PartialEq)]
pub struct Node { pub class: u8, pub op: u8, pub inputs: Vec<u8>, pub arg: Vec<u8> }
#[derive(Clone, Debug, PartialEq)]
pub struct Policy { pub version: u8, pub members: Vec<(u8, B32)>, pub nodes: Vec<Node> }
impl Policy {
    pub fn put(&self, w: W) -> W {
        let mut w = w.u8(self.version).u32(self.members.len() as u32);
        for (k, id) in &self.members { w = w.u8(*k).raw(id); }
        w = w.u32(self.nodes.len() as u32);
        for n in &self.nodes {
            w = w.u8(n.class).u8(n.op).u32(n.inputs.len() as u32).raw(&n.inputs).bytes(&n.arg);
        }
        w
    }
    pub fn encoded(&self) -> Vec<u8> { self.put(W::default()).done() }
    pub fn get(r: &mut Rd) -> Option<Policy> {
        let version = r.u8()?;
        let n = r.u32()?;
        let mut members = vec![];
        for _ in 0..n { members.push((r.u8()?, r.b32()?)); }
        let n = r.u32()?;
        let mut nodes = vec![];
        for _ in 0..n {
            let (class, op) = (r.u8()?, r.u8()?);
            let ni = r.u32()?;
            let mut inputs = vec![];
            for _ in 0..ni { inputs.push(r.u8()?); }
            nodes.push(Node { class, op, inputs, arg: r.bytes()? });
        }
        Some(Policy { version, members, nodes })
    }
    /// Index of an address word among the members (`Policy::member_index`).
    pub fn member_index(&self, id: &B32) -> Option<usize> { self.members.iter().position(|m| &m.1 == id) }
}
#[derive(Clone, Debug, PartialEq)]
pub struct Pending { pub state: u8, pub policy: Policy, pub effective_ms: u64 }
#[derive(Clone, Debug, PartialEq)]
pub struct AccountPolicy { pub policy: Policy, pub pending: Option<Pending>, pub seq: u64 }
impl AccountPolicy {
    pub fn enc(&self) -> Vec<u8> {
        let mut w = self.policy.put(W::rec(0x0109));
        w = match &self.pending { None => w.u8(0), Some(p) => p.policy.put(w.u8(1).u8(p.state)).u64(p.effective_ms) };
        w.u64(self.seq).done()
    }
    pub fn dec(v: &[u8]) -> Option<AccountPolicy> {
        let mut r = Rd::val(v)?;
        let policy = Policy::get(&mut r)?;
        let pending = match r.u8()? { 0 => None, 1 => { let state = r.u8()?; let policy = Policy::get(&mut r)?; Some(Pending { state, policy, effective_ms: r.u64()? }) } _ => return None };
        Some(AccountPolicy { policy, pending, seq: r.u64()? })
    }
}

/// 010b Proposal (field order of state-families.txt; action = BalanceTransferBody with memo as opt).
#[derive(Clone, Debug, PartialEq)]
pub struct Action { pub asset: B32, pub amount: u128, pub recipient_kind: u8, pub recipient: B32, pub memo: Option<B32> }
#[derive(Clone, Debug, PartialEq)]
pub struct Proposal {
    pub account: B32, pub non_member_creator: B32, pub rule_version: u32, pub op_type: u16, pub action: Action, pub policy_hash: B32,
    pub snapshot_day: u32, pub wallet_root: B32, pub snapshot_total: u64, pub created_ms: u64, pub expires_ms: u64, pub queued_ms: u64,
    pub status: u8, pub member_bits: u16, pub sums: Vec<(u128, u32)>, pub approvals: u32,
}
impl Proposal {
    pub fn enc(&self) -> Vec<u8> {
        let a = &self.action;
        let mut w = W::rec(0x010b).raw(&self.account).raw(&self.non_member_creator).u32(self.rule_version).u16(self.op_type).raw(&a.asset).u128(a.amount).u8(a.recipient_kind).raw(&a.recipient).opt32(&a.memo)
            .raw(&self.policy_hash).u32(self.snapshot_day).raw(&self.wallet_root).u64(self.snapshot_total).u64(self.created_ms).u64(self.expires_ms).u64(self.queued_ms).u8(self.status).u16(self.member_bits).u32(self.sums.len() as u32);
        for (wt, c) in &self.sums { w = w.u128(*wt).u32(*c); }
        w.u32(self.approvals).done()
    }
    pub fn dec(v: &[u8]) -> Option<Proposal> {
        let mut r = Rd::val(v)?;
        let (account, non_member_creator, rule_version, op_type) = (r.b32()?, r.b32()?, r.u32()?, r.u16()?);
        let action = Action { asset: r.b32()?, amount: r.u128()?, recipient_kind: r.u8()?, recipient: r.b32()?, memo: r.opt32()? };
        let (policy_hash, snapshot_day, wallet_root, snapshot_total, created_ms, expires_ms, queued_ms, status, member_bits) = (r.b32()?, r.u32()?, r.b32()?, r.u64()?, r.u64()?, r.u64()?, r.u64()?, r.u8()?, r.u16()?);
        let n = r.u32()?;
        let mut sums = vec![];
        for _ in 0..n { sums.push((r.u128()?, r.u32()?)); }
        Some(Proposal { account, non_member_creator, rule_version, op_type, action, policy_hash, snapshot_day, wallet_root, snapshot_total, created_ms, expires_ms, queued_ms, status, member_bits, sums, approvals: r.u32()? })
    }
}

/// 0201 SessionKey. status 1 active, 2 revoked.
#[derive(Clone, Debug, PartialEq)]
pub struct SessionKey { pub key_type: u8, pub public_key: Vec<u8>, pub grant_id: B32, pub status: u8, pub added_height: u64, pub revoked_height: u64, pub lanes_used: u16 }
impl SessionKey {
    pub fn enc(&self) -> Vec<u8> { W::rec(0x0201).u8(self.key_type).bytes(&self.public_key).raw(&self.grant_id).u8(self.status).u64(self.added_height).u64(self.revoked_height).u16(self.lanes_used).done() }
    pub fn dec(v: &[u8]) -> Option<SessionKey> {
        let mut r = Rd::val(v)?;
        Some(SessionKey { key_type: r.u8()?, public_key: r.bytes()?, grant_id: r.b32()?, status: r.u8()?, added_height: r.u64()?, revoked_height: r.u64()?, lanes_used: r.u16()? })
    }
}

/// 0301 Capability. status 1 offered, 2 live (accepted), 4 revoked.
#[derive(Clone, Debug, PartialEq)]
pub struct Capability {
    pub version: u32, pub grantor: B32, pub grantee_kind: u8, pub grantee: B32, pub ops: Vec<u16>, pub flags: u16, pub scopes: Vec<(u16, B32)>,
    /// (kind, assetId, limit, spent)
    pub budgets: Vec<(u8, B32, u128, u128)>, pub not_before: u64, pub expires_at: u64, pub accept_mode: u8, pub status: u8, pub predecessor: Option<B32>, pub created_height: u64,
}
impl Capability {
    pub fn enc(&self) -> Vec<u8> {
        let mut w = W::rec(0x0301).u32(self.version).raw(&self.grantor).u8(self.grantee_kind).raw(&self.grantee).u32(self.ops.len() as u32);
        for o in &self.ops { w = w.u16(*o); }
        w = w.u16(self.flags).u32(self.scopes.len() as u32);
        for (k, id) in &self.scopes { w = w.u16(*k).raw(id); }
        w = w.u32(self.budgets.len() as u32);
        for (k, a, l, s) in &self.budgets { w = w.u8(*k).raw(a).u128(*l).u128(*s); }
        w.u64(self.not_before).u64(self.expires_at).u8(self.accept_mode).u8(self.status).opt32(&self.predecessor).u64(self.created_height).done()
    }
    pub fn dec(v: &[u8]) -> Option<Capability> {
        let mut r = Rd::val(v)?;
        let (version, grantor, grantee_kind, grantee) = (r.u32()?, r.b32()?, r.u8()?, r.b32()?);
        let mut ops = vec![];
        for _ in 0..r.u32()? { ops.push(r.u16()?); }
        let flags = r.u16()?;
        let mut scopes = vec![];
        for _ in 0..r.u32()? { scopes.push((r.u16()?, r.b32()?)); }
        let mut budgets = vec![];
        for _ in 0..r.u32()? { budgets.push((r.u8()?, r.b32()?, r.u128()?, r.u128()?)); }
        Some(Capability { version, grantor, grantee_kind, grantee, ops, flags, scopes, budgets, not_before: r.u64()?, expires_at: r.u64()?, accept_mode: r.u8()?, status: r.u8()?, predecessor: r.opt32()?, created_height: r.u64()? })
    }
}

/// 0701 Rating, 0703 RaterBudget, 0704 RatingTotal.
#[derive(Clone, Debug, PartialEq)]
pub struct Rating { pub value: i64, pub updated: u64, pub via_grant: Option<B32>, pub index: u32 }
impl Rating {
    pub fn enc(&self) -> Vec<u8> { W::rec(0x0701).u64(self.value as u64).u64(self.updated).opt32(&self.via_grant).u32(self.index).done() }
    pub fn dec(v: &[u8]) -> Option<Rating> { let mut r = Rd::val(v)?; Some(Rating { value: r.u64()? as i64, updated: r.u64()?, via_grant: r.opt32()?, index: r.u32()? }) }
}
#[derive(Clone, Debug, PartialEq, Default)]
pub struct RaterBudget { pub spent: u64, pub count: u32, pub rater_index: u32 }
impl RaterBudget {
    pub fn enc(&self) -> Vec<u8> { W::rec(0x0703).u64(self.spent).u32(self.count).u32(self.rater_index).done() }
    pub fn dec(v: &[u8]) -> Option<RaterBudget> { let mut r = Rd::val(v)?; Some(RaterBudget { spent: r.u64()?, count: r.u32()?, rater_index: r.u32()? }) }
}
#[derive(Clone, Debug, PartialEq, Default)]
pub struct Total { pub sum: i128, pub raters: u64 }
impl Total {
    pub fn enc(&self) -> Vec<u8> { W::rec(0x0704).raw(&self.sum.to_be_bytes()).u64(self.raters).done() }
    pub fn dec(v: &[u8]) -> Option<Total> { let mut r = Rd::val(v)?; Some(Total { sum: r.u128()? as i128, raters: r.u64()? }) }
}

/// 0905 Pending, 0906 PendingCount, 0907 PayoutRoute.
#[derive(Clone, Debug, PartialEq)]
pub struct PendingRec { pub recipient: Addr, pub sender: B32, pub expires_ms: u64 }
impl PendingRec {
    pub fn enc(&self) -> Vec<u8> { W::rec(0x0905).raw(&self.recipient).raw(&self.sender).u64(self.expires_ms).done() }
    pub fn dec(v: &[u8]) -> Option<PendingRec> { let mut r = Rd::val(v)?; Some(PendingRec { recipient: r.addr()?, sender: r.b32()?, expires_ms: r.u64()? }) }
}
#[derive(Clone, Debug, PartialEq, Default)]
pub struct PendingCount { pub open: u32, pub next_seq: u64 }
impl PendingCount {
    pub fn enc(&self) -> Vec<u8> { W::rec(0x0906).u32(self.open).u64(self.next_seq).done() }
    pub fn dec(v: &[u8]) -> Option<PendingCount> { let mut r = Rd::val(v)?; Some(PendingCount { open: r.u32()?, next_seq: r.u64()? }) }
}
pub type Leg = (u8, B32, u16);
#[derive(Clone, Debug, PartialEq, Default)]
pub struct Route { pub current: Vec<Leg>, pub next: Vec<Leg>, pub next_from_day: u32 }
impl Route {
    pub fn enc(&self) -> Vec<u8> {
        let mut w = W::rec(0x0907).u32(self.current.len() as u32);
        for (k, id, b) in &self.current { w = w.u8(*k).raw(id).u16(*b); }
        w = w.u32(self.next.len() as u32);
        for (k, id, b) in &self.next { w = w.u8(*k).raw(id).u16(*b); }
        w.u32(self.next_from_day).done()
    }
    pub fn dec(v: &[u8]) -> Option<Route> {
        let mut r = Rd::val(v)?;
        let mut cur = vec![];
        for _ in 0..r.u32()? { cur.push((r.u8()?, r.b32()?, r.u16()?)); }
        let mut next = vec![];
        for _ in 0..r.u32()? { next.push((r.u8()?, r.b32()?, r.u16()?)); }
        Some(Route { current: cur, next, next_from_day: r.u32()? })
    }
}

pub fn u64_val(tag: u16, x: u64) -> Vec<u8> { W::rec(tag).u64(x).done() }
pub fn rd_u64(v: &[u8]) -> Option<u64> { Rd::val(v)?.u64() }
pub fn u128_val(tag: u16, x: u128) -> Vec<u8> { W::rec(tag).u128(x).done() }
pub fn rd_u128(v: &[u8]) -> Option<u128> { Rd::val(v)?.u128() }
pub fn empty_val(tag: u16) -> Vec<u8> { W::rec(tag).done() }
