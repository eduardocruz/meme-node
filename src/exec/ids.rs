//! Hash preimages of OPS-HANDLERS-DERIVED.md (spec PR 66): `DerivedId.v1` / `ObjectId.v1` ids, `PolicyHash.v1`, the `MembershipLog`
//! head chain, the op 0x109 approval digest and approval ids. Port of `tools/derived_ids.py`. K = keccak256, T(tag) = K(tag),
//! U(n) = 32-byte big-endian word. Evidence is `model` (native membership is off at rules 1-5, so no chain record of these
//! families exists); only `asset_fake6529` is verified against archived transfers.
use super::rec::{Action, Log, Policy};
use super::Addr;
use crate::hash::{k, t, u, B32};
use crate::opschema::{hash_struct, schema, Val};

const Z32: B32 = [0u8; 32];
/// `hash::address_word` 0x1033232d0: 12 zero bytes || the 20-byte address.
pub fn word_addr(a: &Addr) -> B32 {
    let mut w = Z32;
    w[12..].copy_from_slice(a);
    w
}

pub const KIND_PRINCIPAL: u16 = 0x101;
pub const KIND_ASSET: u16 = 0x902;
pub const KIND_PENDING: u16 = 0x905;

/// `ids::derived_id` 0x103330290: K(T("6529.DerivedId.v1") || base || U(n) || U(kind)).
pub fn derived_id(base: &B32, n: u64, kind: u16) -> B32 {
    k(&[&t("6529.DerivedId.v1"), base, &u(n), &u(kind)])
}
/// `ids::asset_6529` 0x10332ffe0 = derived_id(0, 0, 0x902).
pub fn asset_6529() -> B32 {
    derived_id(&Z32, 0, KIND_ASSET)
}
/// `ids::asset_fake6529` 0x103330e40 = derived_id(0, 1, 0x902) [verified: the archived transfers' assetId].
pub fn asset_fake6529() -> B32 {
    derived_id(&Z32, 1, KIND_ASSET)
}
/// `ids::pending_id` 0x1033307d0 = derived_id(base, n, 0x905) (meaning of base / n is [INF]).
pub fn pending_id(base: &B32, n: u64) -> B32 {
    derived_id(base, n, KIND_PENDING)
}
/// `ids::holder_id` 0x1033313e0: the 16 bytes sit left-aligned in the base word (bytes 16..31 zero), n = 0, kind 0x101.
pub fn holder_id(x16: &[u8; 16]) -> B32 {
    let mut b = Z32;
    b[..16].copy_from_slice(x16);
    derived_id(&b, 0, KIND_PRINCIPAL)
}
/// The principal id minted for an imported wallet (call at 0x103285788): derived_id(address_word, 1, 0x101).
pub fn principal_id_of_address(a: &Addr) -> B32 {
    derived_id(&word_addr(a), 1, KIND_PRINCIPAL)
}
/// `ids::object_id(txId, index, opType)` 0x1033316b0: K(T("6529.ObjectId.v1") || txId || U(index) || U(opType)). Not DerivedId.v1.
pub fn object_id(tx_id: &B32, index: u32, op: u16) -> B32 {
    k(&[&t("6529.ObjectId.v1"), tx_id, &u(index), &u(op)])
}
/// `ids::key_id(keyType, bytes)` 0x103331150: K(T("6529.KeyId.v1") || U(keyType) || bytes) (key bytes fed raw).
pub fn key_id(key_type: u8, key: &[u8]) -> B32 {
    k(&[&t("6529.KeyId.v1"), &u(key_type), key])
}
/// `ids::category_id` 0x103330a90: K(T("6529.RepCategory.v1") || K(ascii_lowercase(name))); lowercases A-Z only.
pub fn category_id(name: &str) -> B32 {
    let lo: Vec<u8> = name.bytes().map(|c| c.to_ascii_lowercase()).collect();
    k(&[&t("6529.RepCategory.v1"), &k(&[&lo])])
}

/// `category_id` over the raw name bytes (the import file's names): ASCII A-Z lowercased, other bytes unchanged.
pub fn category_id_bytes(name: &[u8]) -> B32 {
    let lo: Vec<u8> = name.iter().map(|c| c.to_ascii_lowercase()).collect();
    k(&[&t("6529.RepCategory.v1"), &k(&[&lo])])
}

// ---------------------------------------------------------------- PolicyHash.v1
/// `Policy::encode` 0x10332d570: the op-body wire codec of the policy (same bytes as the PolicySet body). `Registry::encode` requires
/// every set (members, nodes, a node's inputs) strictly ascending by encoded bytes and never sorts: None otherwise.
pub fn encode_policy(p: &Policy) -> Option<Vec<u8>> {
    let asc = |v: &[Vec<u8>]| v.windows(2).all(|w| w[0] < w[1]);
    let mem: Vec<Vec<u8>> = p.members.iter().map(|(kd, id)| { let mut x = vec![*kd]; x.extend_from_slice(id); x }).collect();
    let nod: Vec<Vec<u8>> = p
        .nodes
        .iter()
        .map(|n| {
            let mut x = vec![n.class, n.op];
            x.extend_from_slice(&(n.inputs.len() as u32).to_be_bytes());
            x.extend_from_slice(&n.inputs);
            x.extend_from_slice(&(n.arg.len() as u32).to_be_bytes());
            x.extend_from_slice(&n.arg);
            x
        })
        .collect();
    let ins_ok = p.nodes.iter().all(|n| n.inputs.windows(2).all(|w| w[0] < w[1]));
    if !(ins_ok && asc(&mem) && asc(&nod)) {
        return None;
    }
    let mut out = vec![p.version];
    out.extend_from_slice(&(mem.len() as u32).to_be_bytes());
    for m in &mem { out.extend_from_slice(m); }
    out.extend_from_slice(&(nod.len() as u32).to_be_bytes());
    for n in &nod { out.extend_from_slice(n); }
    Some(out)
}
/// `shared::policy_hash` 0x103328820: K(T("6529.PolicyHash.v1") || U(seq) || K(encode(Policy))). `seq` is the u64 of the in-force
/// policy view (the 0109 `seq`, [INF]). None when the policy is not canonical (the binary returns a status-0xa error).
pub fn policy_hash(p: &Policy, seq: u64) -> Option<B32> {
    Some(k(&[&t("6529.PolicyHash.v1"), &u(seq), &k(&[&encode_policy(p)?])]))
}

/// `policy::in_force` 0x1031a1df0: the view's seq is the stored `AccountPolicy.seq`, plus 1 when the pending policy is due (`settled`);
/// u64::MAX + 1 is an error (None).
pub fn policy_view_seq(record_seq: u64, pending_settled: bool) -> Option<u64> {
    if pending_settled { record_seq.checked_add(1) } else { Some(record_seq) }
}

// ---------------------------------------------------------------- MembershipLog (0117)
/// `MembershipLog::append` 0x103287b30: head' = K(T("6529.MembershipChange.v1") || head || U(kind) || principalId || word(address)),
/// changes + 1, wallets + 1 (kind 1) / - 1 (kind 2). Any other kind, a changes / wallets overflow or underflow: None (no write).
pub fn membership_append(rec: &Log, kind: u8, principal: &B32, address: &Addr) -> Option<Log> {
    let wallets = match kind {
        1 => rec.wallets.checked_add(1)?,
        2 => rec.wallets.checked_sub(1)?,
        _ => return None,
    };
    let changes = rec.changes.checked_add(1)?;
    let head = k(&[&t("6529.MembershipChange.v1"), &rec.head, &u(kind), principal, &word_addr(address)]);
    Some(Log { head, changes, wallets })
}

// ---------------------------------------------------------------- op 0x109 approval digest and ids
/// `envelope::domain_separator` 0x10333f940 (the op-wire EIP-712 domain).
pub fn domain_separator(network_id: &B32) -> B32 {
    k(&[&k(&[b"EIP712Domain(string name,string version,bytes32 salt)"]), &k(&[b"6529 Network"]), &k(&[b"1"]), network_id])
}
/// A proposal's action as the BalanceTransferBody value (`Op::to_value`, variant 9).
pub fn action_val(a: &Action) -> Val {
    Val::Struct(vec![
        ("assetId".into(), Val::BytesN(a.asset.to_vec())),
        ("amount".into(), Val::Uint(a.amount)),
        ("recipientKind".into(), Val::Uint(a.recipient_kind as u128)),
        ("recipient".into(), Val::BytesN(a.recipient.to_vec())),
        ("memo".into(), Val::Opt(a.memo.map(|m| Box::new(Val::BytesN(m.to_vec()))))),
    ])
}
/// `shared::approve_digest` 0x10332b7c0: K(0x19 0x01 || domainSeparator || hash_struct("ApproveProposal", {proposalId, account, opType,
/// action, expiresAt})). No `kind` word.
pub fn approve_digest(proposal_id: &B32, account: &B32, op_type: u16, action: &Val, expires_at: u64, network_id: &B32) -> B32 {
    let m = Val::Struct(vec![
        ("proposalId".into(), Val::BytesN(proposal_id.to_vec())),
        ("account".into(), Val::BytesN(account.to_vec())),
        ("opType".into(), Val::Uint(op_type as u128)),
        ("action".into(), action.clone()),
        ("expiresAt".into(), Val::Uint(expires_at as u128)),
    ]);
    let sh = hash_struct(&schema().types, "ApproveProposal", &m).expect("ApproveProposal is in the bundled schema");
    k(&[b"\x19\x01", &domain_separator(network_id), &sh])
}
/// `commit::tdh::cid` 0x103b584c0: K(T("6529.TdhIdentity.v1") || U(0x40) || U(n) || word(w_i)...), wallets non-empty and strictly
/// ascending (None otherwise). The kind 2 approval id of a signer with no TDH identity is the lone-wallet cid (0x10318c7e3); that it is
/// the cid of the identity's wallets for a multi-wallet identity is [INF].
pub fn tdh_cid(wallets: &[Addr]) -> Option<B32> {
    if wallets.is_empty() || !wallets.windows(2).all(|w| w[0] < w[1]) {
        return None;
    }
    let words: Vec<B32> = wallets.iter().map(word_addr).collect();
    let (t1, u40, un) = (t("6529.TdhIdentity.v1"), u(0x40u8), u(wallets.len() as u64));
    let mut parts: Vec<&[u8]> = vec![&t1, &u40, &un];
    for w in &words {
        parts.push(w);
    }
    Some(k(&parts))
}

/// secp256k1 signer of a 65-byte signature (r || s || v, v in {0, 1, 27, 28}) over `digest`; None when it does not recover.
pub fn ecrecover(sig: &[u8], digest: &B32) -> Option<Addr> {
    use k256::ecdsa::{RecoveryId, Signature as Sig, VerifyingKey};
    if sig.len() != 65 {
        return None;
    }
    let v = if sig[64] >= 27 { sig[64] - 27 } else { sig[64] };
    let vk = VerifyingKey::recover_from_prehash(digest, &Sig::from_slice(&sig[..64]).ok()?, RecoveryId::from_byte(v)?).ok()?;
    let h = k(&[&vk.to_sec1_point(false).as_bytes()[1..]]);
    Some(h[12..].try_into().unwrap())
}
