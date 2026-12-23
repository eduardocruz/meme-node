//! BalanceTransfer (opType 0x0901) wire decode, EIP-712 txId, sender recovery, fees (spec doc 5, 9.7).
//! General SignedTx envelope + signature parsing; typed body and txId for BalanceTransfer only.
use crate::hash::*;
use anyhow::{bail, ensure, Context, Result};

pub struct Transfer {
    pub asset_id: B32,
    pub amount: u128,
    pub recipient_kind: u8,
    pub recipient: B32,
    pub memo: Option<B32>,
}

/// Fields every transaction carries (the EIP-712 `TxHeader`). Optional fields are a presence byte
/// (0 absent, 1 present then the value) [verified for absent; the present layouts are [INF]].
pub struct Envelope {
    pub rule_version: u32,
    pub principal: B32,
    pub key_type: u8,
    pub key_id: B32,
    pub auth_ref: Option<B32>,
    pub nonce_lane: u32,
    pub nonce: u64,
    pub not_before: u64,
    pub expires_at: u64,
    /// (ethRefNumber, ethRefHash) [INF layout: u64 then bytes32].
    pub eth_ref: Option<(u64, B32)>,
    pub fee_mode: u8,
    pub sponsor_ref: Option<B32>,
    pub max_fee: u128,
    pub max_work: u64,
    pub tip_per_ru: u128,
}

pub struct Signature {
    pub role: u8,
    pub key_type: u8,
    pub sig: Vec<u8>,
    pub proof: Vec<u8>,
}

pub enum Op {
    Transfer(Transfer),
    /// Any other op: body bytes kept raw until its layout is read from the binary (MISSING Part 2 A).
    Opaque,
}

pub struct SignedTx {
    pub env: Envelope,
    pub op_type: u16,
    pub op_version: u16,
    /// Offset where the op body starts (right after opType/opVersion).
    pub body_start: usize,
    pub op: Op,
    /// Offset where the signature section starts (the TxLeaf hashes `tx[sigs_start..]`).
    pub sigs_start: usize,
    pub signatures: Vec<Signature>,
}

struct Cur<'a> {
    b: &'a [u8],
    p: usize,
}
impl<'a> Cur<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        ensure!(self.p + n <= self.b.len(), "tx truncated at offset {}", self.p);
        let s = &self.b[self.p..self.p + n];
        self.p += n;
        Ok(s)
    }
    fn int(&mut self, n: usize) -> Result<u128> {
        Ok(be(self.take(n)?))
    }
    fn b32(&mut self) -> Result<B32> {
        Ok(self.take(32)?.try_into()?)
    }
    fn opt<T>(&mut self, f: impl FnOnce(&mut Self) -> Result<T>) -> Result<Option<T>> {
        match self.int(1)? {
            0 => Ok(None),
            1 => Ok(Some(f(self)?)),
            x => bail!("bad presence byte {x} at offset {}", self.p - 1),
        }
    }
}

fn parse_sigs(b: &[u8], start: usize) -> Result<Vec<Signature>> {
    let mut c = Cur { b, p: start };
    let n = c.int(4)? as usize;
    ensure!((1..=16).contains(&n), "implausible signature count {n}");
    let mut v = Vec::new();
    for _ in 0..n {
        let role = c.int(1)? as u8;
        let key_type = c.int(1)? as u8;
        let l = c.int(4)? as usize;
        let sig = c.take(l)?.to_vec();
        let pl = c.int(4)? as usize;
        let proof = c.take(pl)?.to_vec();
        v.push(Signature { role, key_type, sig, proof });
    }
    ensure!(c.p == b.len(), "{} trailing bytes after signatures", b.len() - c.p);
    Ok(v)
}

pub fn parse_tx(tx: &[u8]) -> Result<SignedTx> {
    let mut c = Cur { b: tx, p: 0 };
    ensure!(c.take(4)? == [0x40, 0x01, 0x00, 0x01] && c.take(32)? == NETWORK_ID, "not a SignedTx v1 for this network");
    let env = Envelope {
        rule_version: c.int(4)? as u32,
        principal: c.b32()?,
        key_type: c.int(1)? as u8,
        key_id: c.b32()?,
        auth_ref: c.opt(|c| c.b32())?,
        nonce_lane: c.int(4)? as u32,
        nonce: c.int(8)? as u64,
        not_before: c.int(8)? as u64,
        expires_at: c.int(8)? as u64,
        eth_ref: c.opt(|c| Ok((c.int(8)? as u64, c.b32()?)))?,
        fee_mode: c.int(1)? as u8,
        sponsor_ref: c.opt(|c| c.b32())?,
        max_fee: c.int(16)?,
        max_work: c.int(8)? as u64,
        tip_per_ru: c.int(16)?,
    };
    let op_type = c.int(2)? as u16;
    let op_version = c.int(2)? as u16;
    let body_start = c.p;
    let (op, sigs_start) = if op_type == 0x0901 && op_version == 1 {
        let t = Transfer { asset_id: c.b32()?, amount: c.int(16)?, recipient_kind: c.int(1)? as u8, recipient: c.b32()?, memo: c.opt(|c| c.b32())? };
        (Op::Transfer(t), c.p)
    } else {
        // Unknown body layout: the signature section is the suffix that parses exactly to the end [INF].
        let s = (c.p..tx.len().saturating_sub(4)).find(|&o| parse_sigs(tx, o).is_ok()).ok_or_else(|| anyhow::anyhow!("cannot locate signature section"))?;
        (Op::Opaque, s)
    };
    let signatures = parse_sigs(tx, sigs_start)?;
    Ok(SignedTx { env, op_type, op_version, body_start, op, sigs_start, signatures })
}

/// Offset of the signature section (what the TxLeaf hashes from).
pub fn sigs_start(tx: &[u8]) -> Result<usize> {
    Ok(parse_tx(tx)?.sigs_start)
}

const HDR_T: &str = "TxHeader(uint32 ruleVersion,bytes32 principal,uint8 keyType,bytes32 keyId,bytes32 authRef,uint32 nonceLane,uint64 nonce,uint64 notBefore,uint64 expiresAt,uint64 ethRefNumber,bytes32 ethRefHash,uint8 feeMode,bytes32 sponsorRef,uint128 maxFee,uint64 maxWork,uint128 tipPerRU)";
const BODY_T: &str = "BalanceTransferBody(bytes32 assetId,uint128 amount,uint8 recipientKind,bytes32 recipient,bytes32 memo)";
const DOMAIN_T: &str = "EIP712Domain(string name,string version,bytes32 salt)";

/// EIP-712 digest = txId. Only ops whose EIP-712 types are known (BalanceTransfer) are supported.
pub fn tx_id(tx: &[u8]) -> Result<B32> {
    let x = parse_tx(tx)?;
    let Op::Transfer(body) = &x.op else {
        // every other op: generic EIP-712 over the embedded op schema (chain.js of 0.27.1, `opschema`)
        return crate::opschema::decode_tx(tx).map(|d| d.tx_id).with_context(|| format!("txId of op 0x{:04x} ({})", x.op_type, crate::ops::lookup(x.op_type).map_or("unknown", |o| o.0)));
    };
    let e = &x.env;
    let z = [0u8; 32];
    let hdr = k(&[
        &k(&[HDR_T.as_bytes()]),
        &u(e.rule_version),
        &e.principal,
        &u(e.key_type),
        &e.key_id,
        &e.auth_ref.unwrap_or(z),
        &u(e.nonce_lane),
        &u(e.nonce),
        &u(e.not_before),
        &u(e.expires_at),
        &u(e.eth_ref.map_or(0, |r| r.0)),
        &e.eth_ref.map_or(z, |r| r.1),
        &u(e.fee_mode),
        &e.sponsor_ref.unwrap_or(z),
        &u(e.max_fee),
        &u(e.max_work),
        &u(e.tip_per_ru),
    ]);
    let b = k(&[&k(&[BODY_T.as_bytes()]), &body.asset_id, &u(body.amount), &u(body.recipient_kind), &body.recipient, &body.memo.unwrap_or(z)]);
    let top_t = format!("BalanceTransfer(TxHeader header,BalanceTransferBody body){BODY_T}{HDR_T}");
    let st = k(&[&k(&[top_t.as_bytes()]), &hdr, &b]);
    let dom = k(&[&k(&[DOMAIN_T.as_bytes()]), &k(&[b"6529 Network"]), &k(&[b"1"]), &NETWORK_ID]);
    Ok(k(&[b"\x19\x01", &dom, &st]))
}

/// Recover the secp256k1 signer address (lowercase 0x hex) of a 65-byte signature over `digest`.
pub fn recover_signer(sig: &[u8], digest: &B32) -> Result<String> {
    use k256::ecdsa::{RecoveryId, Signature as Sig, VerifyingKey};
    ensure!(sig.len() == 65, "signature is {} bytes, not 65", sig.len());
    let v = if sig[64] >= 27 { sig[64] - 27 } else { sig[64] };
    let Some(rid) = RecoveryId::from_byte(v) else { bail!("bad recovery id {v}") };
    let vk = VerifyingKey::recover_from_prehash(digest, &Sig::from_slice(&sig[..64])?, rid)?;
    let h = k(&[&vk.to_sec1_point(false).as_bytes()[1..]]);
    Ok(hex0x(&h[12..]))
}

/// Recover the secp256k1 signer address (lowercase 0x hex) from the first 65-byte signature.
pub fn tx_sender(tx: &[u8]) -> Result<String> {
    let x = parse_tx(tx)?;
    let s = x.signatures.iter().find(|s| s.sig.len() == 65).ok_or_else(|| anyhow::anyhow!("no 65-byte signature"))?;
    recover_signer(&s.sig, &tx_id(tx)?)
}

/// fee = bytes * 1.6e12 + RU * 1.6e10 (rule v5).
pub fn fee(tx_bytes: u128, ru: u128) -> u128 {
    tx_bytes * 1_600_000_000_000 + ru * 16_000_000_000
}

#[cfg(test)]
mod tests {
    use super::*;
    /// Block 54,114: the signature list is the wallet key (role 0, keyType 1, 65 bytes) and one NEW_SIGNER entry (role 6, keyType 5 = P-256: 64-byte signature, the 33-byte compressed key as proof).
    #[test]
    fn the_new_signer_entry_of_block_54114_is_a_p256_key_entry() {
        let tx = unhex(std::fs::read_to_string("testdata/tx-54114.hex").unwrap().trim()).unwrap();
        let x = parse_tx(&tx).unwrap();
        let e = &x.signatures[1];
        assert_eq!((e.role, e.key_type, e.sig.len(), e.proof.len()), (6, 5, 64, 33));
    }

    fn sample() -> Vec<u8> {
        let txt = std::fs::read_to_string("testdata/blocks-dump.txt").unwrap();
        let v: serde_json::Value = serde_json::from_str(txt.lines().next().unwrap()).unwrap();
        let body = crate::body::parse_body(&unhex(v["body"].as_str().unwrap()).unwrap()).unwrap();
        body.sections.into_iter().find(|s| s.0 == 6).unwrap().1.remove(0)
    }
    #[test]
    fn sample_transfer_parses() {
        let tx = sample();
        let p = parse_tx(&tx).unwrap();
        assert_eq!((p.op_type, p.sigs_start, p.signatures.len(), tx.len()), (0x901, 263, 1, 342));
        assert!(p.env.auth_ref.is_none() && p.env.eth_ref.is_none() && p.env.sponsor_ref.is_none());
    }
    #[test]
    fn unknown_op_locates_signature_section() {
        // Rewrite the sample as an unknown op 0x0902 with a 10-byte body: signature section found by scan.
        let tx = sample();
        let mut o = tx[..177].to_vec();
        o.extend_from_slice(&[0x09, 0x02, 0x00, 0x01]);
        o.extend_from_slice(&[7u8; 10]);
        o.extend_from_slice(&tx[263..]);
        let p = parse_tx(&o).unwrap();
        assert!(matches!(p.op, Op::Opaque) && p.sigs_start == 191);
        assert!(tx_id(&o).is_err());
    }
    #[test]
    fn optional_fields_roundtrip_length() {
        // authRef present (+32 bytes): offsets shift but parsing still succeeds.
        let tx = sample();
        let mut o = tx[..105].to_vec();
        o.push(1);
        o.extend_from_slice(&[9u8; 32]);
        o.extend_from_slice(&tx[106..]);
        let p = parse_tx(&o).unwrap();
        assert_eq!(p.env.auth_ref, Some([9u8; 32]));
        assert_eq!(p.sigs_start, 263 + 32);
    }
}
