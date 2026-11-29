//! Release signing: Ed25519 over a manifest, public keys embedded in the binary.
//!
//! The signed message is `DOMAIN || manifest_bytes` (the exact bytes of the manifest file; no re-serialisation).
//! The manifest names the version, target, artifact file, its sha256 and size, and `min_version`.
//! The private seed lives only on the release machine (never in the repository): `release keygen` writes it with
//! mode 0600 and refuses any path inside a git work tree.
use anyhow::{anyhow, bail, ensure, Context, Result};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::path::Path;

/// Domain separation prefix of the signed message.
pub const DOMAIN: &[u8] = b"meme-watcher release v1\x00";
pub const MANIFEST_MAX: usize = 16 * 1024;
pub const SIG_MAX: usize = 4 * 1024;

/// Embedded key list (data/release-keys.json). Empty until the real release key is committed.
pub const EMBEDDED_KEYS: &str = include_str!("../../data/release-keys.json");

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Manifest {
    pub schema: u32,
    pub product: String,
    pub version: String,
    pub target: String,
    /// File name of the artifact (`meme-watcher-<version>-<target>.tar.gz`).
    pub artifact: String,
    pub sha256: String,
    pub size: u64,
    /// Oldest installed version allowed to update straight to this release.
    pub min_version: String,
    pub created: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SigFile {
    pub alg: String,
    pub key_id: String,
    pub sig: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseKey {
    pub id: String,
    pub public: [u8; 32],
    pub revoked: bool,
}

pub fn key_id(public: &[u8; 32]) -> String {
    hex::encode(&Sha256::digest(public)[..8])
}

#[derive(Deserialize)]
struct KeysFile {
    schema: u32,
    keys: Vec<KeyEntry>,
}
#[derive(Deserialize)]
struct KeyEntry {
    id: String,
    alg: String,
    public: String,
    #[serde(default)]
    status: String,
}

/// Parse a key list. The `id` of each entry must equal the id derived from the public key.
pub fn parse_keys(json: &str) -> Result<Vec<ReleaseKey>> {
    let f: KeysFile = serde_json::from_str(json).context("release-keys.json")?;
    ensure!(f.schema == 1, "release-keys.json: unsupported schema {}", f.schema);
    let mut out = Vec::new();
    for k in f.keys {
        ensure!(k.alg == "ed25519", "release key {}: unsupported algorithm {:?}", k.id, k.alg);
        let raw = hex::decode(&k.public).context("release key public")?;
        let public: [u8; 32] = raw.try_into().map_err(|_| anyhow!("release key {}: public key is not 32 bytes", k.id))?;
        VerifyingKey::from_bytes(&public).map_err(|e| anyhow!("release key {}: {e}", k.id))?;
        ensure!(key_id(&public) == k.id, "release key id {} does not match its public key", k.id);
        let revoked = match k.status.as_str() {
            "" | "active" => false,
            "revoked" => true,
            s => bail!("release key {}: unknown status {s:?}", k.id),
        };
        ensure!(!out.iter().any(|o: &ReleaseKey| o.id == k.id), "duplicate release key {}", k.id);
        out.push(ReleaseKey { id: k.id, public, revoked });
    }
    Ok(out)
}

pub fn embedded_keys() -> Result<Vec<ReleaseKey>> {
    parse_keys(EMBEDDED_KEYS)
}

fn message(manifest: &[u8]) -> Vec<u8> {
    let mut m = DOMAIN.to_vec();
    m.extend_from_slice(manifest);
    m
}

/// Verify the signature file over the manifest bytes with the key list, then parse and sanity-check the manifest.
/// Nothing from the manifest is trusted before this returns Ok.
pub fn verify_manifest(keys: &[ReleaseKey], manifest: &[u8], sig: &[u8]) -> Result<Manifest> {
    ensure!(!keys.is_empty(), "no release keys are embedded in this binary: refusing every update");
    ensure!(manifest.len() <= MANIFEST_MAX && sig.len() <= SIG_MAX, "manifest or signature too large");
    let sf: SigFile = serde_json::from_slice(sig).context("signature file is not valid")?;
    ensure!(sf.alg == "ed25519", "unsupported signature algorithm {:?}", sf.alg);
    let key = keys.iter().find(|k| k.id == sf.key_id).ok_or_else(|| anyhow!("signed by unknown key {}: refusing", sf.key_id))?;
    ensure!(!key.revoked, "signing key {} is revoked: refusing", key.id);
    let raw = hex::decode(&sf.sig).context("signature hex")?;
    let arr: [u8; 64] = raw.try_into().map_err(|_| anyhow!("signature is not 64 bytes"))?;
    let vk = VerifyingKey::from_bytes(&key.public).map_err(|e| anyhow!("bad embedded key: {e}"))?;
    vk.verify_strict(&message(manifest), &Signature::from_bytes(&arr)).map_err(|_| anyhow!("bad signature: refusing"))?;
    let m: Manifest = serde_json::from_slice(manifest).context("manifest is not valid")?;
    ensure!(m.schema == 1, "unsupported manifest schema {}", m.schema);
    ensure!(m.sha256.len() == 64 && m.sha256.bytes().all(|b| b.is_ascii_hexdigit()), "manifest sha256 is not 64 hex digits");
    Ok(m)
}

pub fn artifact_name(version: &str, target: &str) -> String {
    format!("meme-watcher-{version}-{target}.tar.gz")
}

/// Read a 32-byte seed file (64 hex digits). Refuses a file that other users can read.
pub fn read_seed(path: &Path) -> Result<SigningKey> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(path).with_context(|| format!("key file {}", path.display()))?.permissions().mode();
        ensure!(mode & 0o077 == 0, "key file {} is accessible to other users (mode {:o}): chmod 600 it", path.display(), mode & 0o777);
    }
    let t = std::fs::read_to_string(path).with_context(|| format!("key file {}", path.display()))?;
    let raw = hex::decode(t.trim()).map_err(|_| anyhow!("key file is not 64 hex digits"))?;
    let seed: [u8; 32] = raw.try_into().map_err(|_| anyhow!("key file is not 32 bytes"))?;
    Ok(SigningKey::from_bytes(&seed))
}

fn outside_git(path: &Path) -> Result<()> {
    let abs = if path.is_absolute() { path.to_path_buf() } else { std::env::current_dir()?.join(path) };
    for a in abs.ancestors().skip(1) {
        ensure!(!a.join(".git").exists(), "refusing {}: inside a git work tree (a private key must never sit in a repository)", path.display());
    }
    Ok(())
}

/// Generate a fresh seed from the OS, write it to `out` (mode 0600, must not exist) and return the public key.
pub fn keygen(out: &Path) -> Result<VerifyingKey> {
    outside_git(out)?;
    let mut seed = [0u8; 32];
    std::fs::File::open("/dev/urandom").context("/dev/urandom")?.read_exact(&mut seed)?;
    let mut f = {
        let mut o = std::fs::OpenOptions::new();
        o.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            o.mode(0o600);
        }
        o.open(out).with_context(|| format!("create {} (it must not exist)", out.display()))?
    };
    writeln!(f, "{}", hex::encode(seed))?;
    f.sync_all()?;
    Ok(SigningKey::from_bytes(&seed).verifying_key())
}

/// Entry for data/release-keys.json for a public key.
pub fn key_entry_json(vk: &VerifyingKey) -> serde_json::Value {
    let p = vk.to_bytes();
    serde_json::json!({"id": key_id(&p), "alg": "ed25519", "public": hex::encode(p), "status": "active"})
}

pub struct Signed {
    pub manifest_path: std::path::PathBuf,
    pub sig_path: std::path::PathBuf,
    pub manifest: Manifest,
}

/// Hash `artifact`, write `<artifact>.manifest.json` and `<artifact>.sig` next to it (or in `out_dir`).
pub fn sign_artifact(key: &SigningKey, artifact: &Path, version: &str, target: &str, min_version: &str, created: &str, out_dir: Option<&Path>) -> Result<Signed> {
    crate::version::Semver::parse(version)?;
    crate::version::Semver::parse(min_version)?;
    ensure!(target.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.') && !target.is_empty(), "bad target {target:?}");
    let name = artifact.file_name().and_then(|n| n.to_str()).ok_or_else(|| anyhow!("bad artifact path"))?.to_string();
    ensure!(name == artifact_name(version, target), "artifact must be named {} (got {name})", artifact_name(version, target));
    let bytes = std::fs::read(artifact).with_context(|| format!("artifact {}", artifact.display()))?;
    let m = Manifest {
        schema: 1,
        product: crate::version::PRODUCT.into(),
        version: version.into(),
        target: target.into(),
        artifact: name.clone(),
        sha256: hex::encode(Sha256::digest(&bytes)),
        size: bytes.len() as u64,
        min_version: min_version.into(),
        created: created.into(),
    };
    let mbytes = serde_json::to_vec_pretty(&m)?;
    let sig = key.sign(&message(&mbytes));
    let sf = SigFile { alg: "ed25519".into(), key_id: key_id(&key.verifying_key().to_bytes()), sig: hex::encode(sig.to_bytes()) };
    let dir = out_dir.map(Path::to_path_buf).unwrap_or_else(|| artifact.parent().map(Path::to_path_buf).unwrap_or_default());
    let manifest_path = dir.join(format!("{name}.manifest.json"));
    let sig_path = dir.join(format!("{name}.sig"));
    std::fs::write(&manifest_path, &mbytes)?;
    std::fs::write(&sig_path, serde_json::to_vec_pretty(&sf)?)?;
    Ok(Signed { manifest_path, sig_path, manifest: m })
}

#[cfg(test)]
mod tests {
    use super::*;

    pub fn test_key(n: u8) -> SigningKey {
        SigningKey::from_bytes(&[n; 32])
    }
    pub fn test_keys(k: &SigningKey) -> Vec<ReleaseKey> {
        let p = k.verifying_key().to_bytes();
        vec![ReleaseKey { id: key_id(&p), public: p, revoked: false }]
    }

    #[test]
    fn embedded_list_parses() {
        embedded_keys().unwrap();
    }

    #[test]
    fn roundtrip_and_tamper() {
        let k = test_key(7);
        let keys = test_keys(&k);
        let m = br#"{"schema":1,"product":"meme-watcher","version":"0.2.0","target":"t","artifact":"a","sha256":"0000000000000000000000000000000000000000000000000000000000000000","size":1,"min_version":"0.1.0","created":"x"}"#;
        let sig = serde_json::to_vec(&SigFile { alg: "ed25519".into(), key_id: keys[0].id.clone(), sig: hex::encode(k.sign(&message(m)).to_bytes()) }).unwrap();
        assert_eq!(verify_manifest(&keys, m, &sig).unwrap().version, "0.2.0");
        let mut bad = m.to_vec();
        bad[20] ^= 1;
        assert!(verify_manifest(&keys, &bad, &sig).is_err());
        assert!(verify_manifest(&test_keys(&test_key(8)), m, &sig).unwrap_err().to_string().contains("unknown key"));
        assert!(verify_manifest(&[], m, &sig).unwrap_err().to_string().contains("no release keys"));
        let mut rev = keys.clone();
        rev[0].revoked = true;
        assert!(verify_manifest(&rev, m, &sig).unwrap_err().to_string().contains("revoked"));
    }

    #[test]
    fn key_list_rules() {
        let k = test_key(3).verifying_key();
        let good = serde_json::json!({"schema":1,"keys":[key_entry_json(&k)]}).to_string();
        assert_eq!(parse_keys(&good).unwrap().len(), 1);
        let mut e = key_entry_json(&k);
        e["id"] = "0000000000000000".into();
        assert!(parse_keys(&serde_json::json!({"schema":1,"keys":[e]}).to_string()).is_err());
    }
}
