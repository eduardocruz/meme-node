//! BalanceTransfer (opType 0x0901) wire decode, EIP-712 txId, sender recovery, fees (spec doc 5, 9.7).
//! Only the 342-byte form with every optional field absent is decoded; other forms return an error.
use crate::hash::*;
use anyhow::{bail, ensure, Result};

pub struct Transfer {
    pub rule_version: u32,
    pub principal: B32,
    pub key_type: u8,
    pub key_id: B32,
    pub nonce_lane: u32,
    pub nonce: u64,
    pub not_before: u64,
    pub expires_at: u64,
    pub fee_mode: u8,
    pub max_fee: u128,
    pub max_work: u64,
    pub tip_per_ru: u128,
    pub asset_id: B32,
    pub amount: u128,
    pub recipient_kind: u8,
    pub recipient: B32,
    pub sig: [u8; 65],
}

pub fn decode_transfer(tx: &[u8]) -> Result<Transfer> {
    ensure!(tx.len() >= 338, "tx too short for BalanceTransfer ({} bytes)", tx.len());
    ensure!(tx[..4] == [0x40, 0x01, 0x00, 0x01] && tx[4..36] == NETWORK_ID, "not a SignedTx v1 for this network");
    ensure!(tx[105] == 0 && tx[134] == 0 && tx[136] == 0 && tx[262] == 0, "optional field present: offsets shift (unsupported)");
    ensure!(tx[177..181] == [0x09, 0x01, 0x00, 0x01], "not BalanceTransfer v1");
    let g = |a: usize, b: usize| be(&tx[a..b]);
    Ok(Transfer {
        rule_version: g(36, 40) as u32,
        principal: tx[40..72].try_into()?,
        key_type: tx[72],
        key_id: tx[73..105].try_into()?,
        nonce_lane: g(106, 110) as u32,
        nonce: g(110, 118) as u64,
        not_before: g(118, 126) as u64,
        expires_at: g(126, 134) as u64,
        fee_mode: tx[135],
        max_fee: g(137, 153),
        max_work: g(153, 161) as u64,
        tip_per_ru: g(161, 177),
        asset_id: tx[181..213].try_into()?,
        amount: g(213, 229),
        recipient_kind: tx[229],
        recipient: tx[230..262].try_into()?,
        sig: tx[273..338].try_into()?,
    })
}

const HDR_T: &str = "TxHeader(uint32 ruleVersion,bytes32 principal,uint8 keyType,bytes32 keyId,bytes32 authRef,uint32 nonceLane,uint64 nonce,uint64 notBefore,uint64 expiresAt,uint64 ethRefNumber,bytes32 ethRefHash,uint8 feeMode,bytes32 sponsorRef,uint128 maxFee,uint64 maxWork,uint128 tipPerRU)";
const BODY_T: &str = "BalanceTransferBody(bytes32 assetId,uint128 amount,uint8 recipientKind,bytes32 recipient,bytes32 memo)";
const DOMAIN_T: &str = "EIP712Domain(string name,string version,bytes32 salt)";

/// EIP-712 digest = txId.
pub fn tx_id(tx: &[u8]) -> Result<B32> {
    let x = decode_transfer(tx)?;
    let z = [0u8; 32];
    let hdr = k(&[
        &k(&[HDR_T.as_bytes()]),
        &u(x.rule_version),
        &x.principal,
        &u(x.key_type),
        &x.key_id,
        &z, // authRef (absent)
        &u(x.nonce_lane),
        &u(x.nonce),
        &u(x.not_before),
        &u(x.expires_at),
        &u(0u8), // ethRefNumber
        &z,      // ethRefHash
        &u(x.fee_mode),
        &z, // sponsorRef
        &u(x.max_fee),
        &u(x.max_work),
        &u(x.tip_per_ru),
    ]);
    let body = k(&[&k(&[BODY_T.as_bytes()]), &x.asset_id, &u(x.amount), &u(x.recipient_kind), &x.recipient, &z]);
    let top_t = format!("BalanceTransfer(TxHeader header,BalanceTransferBody body){BODY_T}{HDR_T}");
    let st = k(&[&k(&[top_t.as_bytes()]), &hdr, &body]);
    let dom = k(&[&k(&[DOMAIN_T.as_bytes()]), &k(&[b"6529 Network"]), &k(&[b"1"]), &NETWORK_ID]);
    Ok(k(&[b"\x19\x01", &dom, &st]))
}

/// Recover the secp256k1 signer address (lowercase 0x hex) of the txId digest.
pub fn tx_sender(tx: &[u8]) -> Result<String> {
    use k256::ecdsa::{RecoveryId, Signature, VerifyingKey};
    let x = decode_transfer(tx)?;
    let v = if x.sig[64] >= 27 { x.sig[64] - 27 } else { x.sig[64] };
    let Some(rid) = RecoveryId::from_byte(v) else { bail!("bad recovery id {v}") };
    let sig = Signature::from_slice(&x.sig[..64])?;
    let vk = VerifyingKey::recover_from_prehash(&tx_id(tx)?, &sig, rid)?;
    let pt = vk.to_sec1_point(false);
    let h = k(&[&pt.as_bytes()[1..]]);
    Ok(hex0x(&h[12..]))
}

/// fee = bytes * 1.6e12 + RU * 1.6e10 (rule v5).
pub fn fee(tx_bytes: u128, ru: u128) -> u128 {
    tx_bytes * 1_600_000_000_000 + ru * 16_000_000_000
}
