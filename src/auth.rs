//! Block body section 4: validator key authorizations (spec ROSTER-RULES.md section 3).
//! Kind 2 GrantAuthorization: `u16 2 | account addr20 | u64 authVersion | u64 refBlockNumber | b32 refBlockHash | u32 n |
//! n x (pubkey48 | u16 bps | pop96) | sig65`, EIP-712 signed by the account's wallet. Kind 3 Rejoin: `u16 3 | account32 | keyId32 | u32 day | sig96`.
use crate::hash::*;
use crate::opschema::{hash_struct, Fields, Ty, Val};
use anyhow::{bail, ensure, Result};
use std::collections::BTreeMap;

/// registryDomain of mainnet (EIP-712 salt of the grant domain) [ROSTER-RULES.md section 3].
pub const REGISTRY_DOMAIN: &str = "a4d41ae1171d32737944fb118f91b8dba1d7084559658d457310a4bf12e52bf0";
pub const GRANT_PURPOSE: &str = "These keys may sign daily TDH roots for this account and nothing else. They cannot move NFTs or funds.";

pub struct GrantKey {
    pub pubkey: [u8; 48],
    pub bps: u16,
    pub pop: [u8; 96],
}
pub struct Grant {
    pub account: [u8; 20],
    pub version: u64,
    pub ref_number: u64,
    pub ref_hash: B32,
    pub keys: Vec<GrantKey>,
    pub sig: [u8; 65],
}
pub struct Rejoin {
    pub account: B32,
    pub key_id: B32,
    pub day: u32,
    pub sig: [u8; 96],
}
pub enum Item {
    Grant(Grant),
    Rejoin(Rejoin),
}

/// key_id = K(T("6529.KeyId.v1") || U(4) || K(pubkey)) [verified: every grant key has a 0c13 record].
pub fn key_id(pubkey: &[u8]) -> B32 {
    k(&[&t("6529.KeyId.v1"), &u(4u8), &k(&[pubkey])])
}

pub fn parse_item(it: &[u8]) -> Result<Item> {
    ensure!(it.len() >= 2, "auth item too short");
    match be(&it[..2]) {
        2 => {
            ensure!(it.len() >= 2 + 20 + 8 + 8 + 32 + 4 + 65, "grant too short");
            let n = be(&it[70..74]) as usize;
            ensure!(it.len() == 139 + 146 * n, "grant length {} != 139 + 146*{n}", it.len());
            let keys = (0..n)
                .map(|i| {
                    let o = 74 + 146 * i;
                    GrantKey { pubkey: it[o..o + 48].try_into().unwrap(), bps: be(&it[o + 48..o + 50]) as u16, pop: it[o + 50..o + 146].try_into().unwrap() }
                })
                .collect();
            Ok(Item::Grant(Grant { account: it[2..22].try_into()?, version: be(&it[22..30]) as u64, ref_number: be(&it[30..38]) as u64, ref_hash: it[38..70].try_into()?, keys, sig: it[it.len() - 65..].try_into()? }))
        }
        3 => {
            ensure!(it.len() == 166, "rejoin length {} != 166", it.len());
            Ok(Item::Rejoin(Rejoin { account: it[2..34].try_into()?, key_id: it[34..66].try_into()?, day: be(&it[66..70]) as u32, sig: it[70..166].try_into()? }))
        }
        x => bail!("auth item kind {x}"),
    }
}

fn types() -> BTreeMap<String, Fields> {
    let mut m = BTreeMap::new();
    m.insert("EIP712Domain".to_string(), vec![("name".into(), Ty::Str(64)), ("version".into(), Ty::Str(8)), ("salt".into(), Ty::BytesN(32))]);
    m.insert("ValidatorKey".to_string(), vec![("pubkey".into(), Ty::Bytes(48)), ("share".into(), Ty::Uint(16))]);
    m.insert(
        "ValidatorGrant".to_string(),
        vec![
            ("purpose".into(), Ty::Str(256)),
            ("account".into(), Ty::Address),
            ("authVersion".into(), Ty::Uint(64)),
            ("refBlockNumber".into(), Ty::Uint(64)),
            ("refBlockHash".into(), Ty::BytesN(32)),
            ("keys".into(), Ty::Arr(64, Box::new(Ty::Struct("ValidatorKey".into())))),
        ],
    );
    m
}

pub fn grant_digest(g: &Grant) -> Result<B32> {
    let ty = types();
    let v = Val::Struct(vec![
        ("purpose".into(), Val::Str(GRANT_PURPOSE.into())),
        ("account".into(), Val::Addr(g.account)),
        ("authVersion".into(), Val::Uint(g.version as u128)),
        ("refBlockNumber".into(), Val::Uint(g.ref_number as u128)),
        ("refBlockHash".into(), Val::BytesN(g.ref_hash.to_vec())),
        ("keys".into(), Val::Arr(g.keys.iter().map(|x| Val::Struct(vec![("pubkey".into(), Val::Bytes(x.pubkey.to_vec())), ("share".into(), Val::Uint(x.bps as u128))])).collect())),
    ]);
    let sh = hash_struct(&ty, "ValidatorGrant", &v)?;
    let dom = Val::Struct(vec![("name".into(), Val::Str("6529 Validator".into())), ("version".into(), Val::Str("1".into())), ("salt".into(), Val::BytesN(unhex(REGISTRY_DOMAIN)?))]);
    let dh = hash_struct(&ty, "EIP712Domain", &dom)?;
    Ok(k(&[b"\x19\x01", &dh, &sh]))
}

/// Recover the signing address of a grant (lowercase 20 bytes).
pub fn grant_signer(g: &Grant) -> Result<[u8; 20]> {
    use k256::ecdsa::{RecoveryId, Signature as Sig, VerifyingKey};
    let v = if g.sig[64] >= 27 { g.sig[64] - 27 } else { g.sig[64] };
    let Some(rid) = RecoveryId::from_byte(v) else { bail!("bad recovery id {v}") };
    let vk = VerifyingKey::recover_from_prehash(&grant_digest(g)?, &Sig::from_slice(&g.sig[..64])?, rid)?;
    let h = k(&[&vk.to_sec1_point(false).as_bytes()[1..]]);
    Ok(h[12..].try_into()?)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_bad_lengths() {
        assert!(parse_item(&[0, 2, 1, 2, 3]).is_err());
        assert!(parse_item(&[0, 9]).is_err());
        assert!(parse_item(&[0, 3, 0]).is_err());
    }
}
