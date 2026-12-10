//! ML-KEM-1024 (FIPS 203) keys for the hybrid key wrap of envelope v2 (`crypto`). A decapsulation key is never
//! stored: it is derived from a 32-byte seed (an identity seed, or a node's random per-epoch encryption seed) as the
//! FIPS 203 key generation seed (d, z) = the first 64 bytes of BLAKE3's derive_key XOF under a context naming the
//! seed's role, so the same seed gives unrelated X25519 and ML-KEM keys, and an identity seed's ML-KEM key says
//! nothing about any epoch's.

use anyhow::{anyhow, bail, Result};
use ml_kem::array::Array;
use ml_kem::{Decapsulate, DecapsulationKey, EncapsulationKey, KeyExport, MlKem1024};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::keys::{fmt_key, parse_key, PublicKey, Seed};
use crate::{b64u, b64u_decode};

/// Encapsulation (public) key bytes.
pub const EK_LEN: usize = 1568;
/// Ciphertext bytes.
pub const CT_LEN: usize = 1568;

/// The ML-KEM key of an identity (agent or node) seed.
pub const IDENTITY_CONTEXT: &str = "islandmail v2 mlkem seed";
/// The ML-KEM key of a node's per-epoch encryption seed (random, never derived from the identity).
pub const EPOCH_CONTEXT: &str = "islandmail v2 epoch mlkem seed";

/// FIPS 203 (d || z) from a 32-byte seed under `context`.
fn kem_seed(context: &str, seed: &[u8; 32]) -> Zeroizing<[u8; 64]> {
    let mut out = Zeroizing::new([0u8; 64]);
    let mut h = blake3::Hasher::new_derive_key(context);
    h.update(seed);
    h.finalize_xof().fill(&mut out[..]);
    out
}

/// A decapsulation key (zeroized on drop).
#[derive(Clone)]
pub struct KemSecret(DecapsulationKey<MlKem1024>);

impl KemSecret {
    pub fn derive(context: &str, seed: &[u8; 32]) -> Self {
        Self::from_dz(&kem_seed(context, seed))
    }

    /// From FIPS 203's 64-byte key generation seed d || z (ML-KEM.KeyGen_internal(d, z)).
    pub fn from_dz(dz: &[u8; 64]) -> Self {
        KemSecret(DecapsulationKey::from_seed(Array::from(*dz)))
    }

    /// A fresh random key.
    pub fn random() -> Self {
        Self::from_dz(&Zeroizing::new(crate::random_bytes::<64>()))
    }

    pub fn public(&self) -> KemPublic {
        let bytes: [u8; EK_LEN] = self.0.encapsulation_key().to_bytes().into();
        KemPublic { hash: ek_hash(&bytes), bytes: Box::new(bytes) }
    }

    /// ML-KEM.Decaps. A ciphertext for another key gives an unrelated pseudorandom secret (implicit rejection), never
    /// an error, and takes the same time.
    pub fn decapsulate(&self, ct: &[u8; CT_LEN]) -> Zeroizing<[u8; 32]> {
        let k = self.0.decapsulate(&Array::from(*ct));
        Zeroizing::new(k.into())
    }

    #[cfg(test)]
    pub(crate) fn inner(&self) -> &DecapsulationKey<MlKem1024> {
        &self.0
    }
}

impl std::fmt::Debug for KemSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "KemSecret(..)")
    }
}

/// The digest of an encapsulation key that the hybrid wrap binds (BLAKE3 under its own context).
fn ek_hash(ek: &[u8; EK_LEN]) -> [u8; 32] {
    blake3::derive_key("islandmail v2 mlkem ek hash", ek)
}

/// An encapsulation key, checked as FIPS 203 requires (every coefficient below q).
#[derive(Clone, PartialEq, Eq)]
pub struct KemPublic {
    bytes: Box<[u8; EK_LEN]>,
    hash: [u8; 32],
}

impl std::fmt::Debug for KemPublic {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "KemPublic({})", blake3::Hash::from(self.hash).to_hex().get(..16).unwrap_or(""))
    }
}

impl KemPublic {
    pub fn from_bytes(b: &[u8]) -> Result<Self> {
        let bytes: [u8; EK_LEN] = b.try_into().map_err(|_| anyhow!("ML-KEM-1024 key must be {EK_LEN} bytes"))?;
        // The modulus check of FIPS 203 7.2: a key that does not re-encode to itself is refused.
        let ek = EncapsulationKey::<MlKem1024>::new(&Array::from(bytes)).map_err(|_| anyhow!("invalid ML-KEM-1024 key"))?;
        let again: [u8; EK_LEN] = ek.to_bytes().into();
        if again != bytes {
            bail!("invalid ML-KEM-1024 key");
        }
        Ok(KemPublic { hash: ek_hash(&bytes), bytes: Box::new(bytes) })
    }

    pub fn bytes(&self) -> &[u8; EK_LEN] {
        &self.bytes
    }

    pub fn hash(&self) -> &[u8; 32] {
        &self.hash
    }

    /// ML-KEM.Encaps with fresh randomness: (ciphertext, shared secret).
    pub fn encapsulate(&self) -> ([u8; CT_LEN], Zeroizing<[u8; 32]>) {
        self.encapsulate_with(&Zeroizing::new(crate::random_bytes::<32>()))
    }

    /// ML-KEM.Encaps_internal with the given 32 random bytes `m` (known-answer tests; never reuse `m`).
    pub fn encapsulate_with(&self, m: &[u8; 32]) -> ([u8; CT_LEN], Zeroizing<[u8; 32]>) {
        let ek = EncapsulationKey::<MlKem1024>::new(&Array::from(*self.bytes)).expect("checked when parsed");
        let (ct, k) = ek.encapsulate_deterministic(&Array::from(*m));
        (ct.into(), Zeroizing::new(k.into()))
    }
}

impl Seed {
    /// This identity's ML-KEM-1024 key (`IDENTITY_CONTEXT`).
    pub fn kem(&self) -> KemSecret {
        KemSecret::derive(IDENTITY_CONTEXT, self.bytes())
    }

    /// The signed record of this identity's ML-KEM key, for peers to wrap to it: bound to `network`, or v1.
    pub fn kem_record(&self, network: Option<&str>) -> IdentityKem {
        IdentityKem::issue(self, false, network)
    }
}

/// An identity's ML-KEM-1024 encapsulation key, signed by its Ed25519 key: what a sender needs to wrap to that
/// identity in envelope v2 (its X25519 key still comes from the Ed25519 key itself).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityKem {
    /// `ed25519:...`
    pub key: String,
    /// base64url of the 1568-byte encapsulation key.
    pub mlkem: String,
    pub sig: String,
}

impl IdentityKem {
    /// Signed by the seed's Ed25519 key, or by its hybrid key when its key event log made it hybrid.
    pub fn issue(seed: &Seed, hybrid: bool, network: Option<&str>) -> Self {
        let mut r = IdentityKem { key: fmt_key(&seed.public()), mlkem: b64u(seed.kem().public().bytes()), sig: String::new() };
        r.sig = b64u(&crate::sigs::agent_sign(seed, hybrid, &r.bytes(network)));
        r
    }

    /// `crate::signed`, or for v1 the same PAE without the network.
    fn bytes(&self, network: Option<&str>) -> Vec<u8> {
        const D: &str = "islandmail/identity-mlkem1024/v2";
        let f: [&[u8]; 2] = [self.key.as_bytes(), self.mlkem.as_bytes()];
        network.map_or_else(|| crate::paseto::pae(&[D.as_bytes(), f[0], f[1]]), |n| crate::signed(D, n, &f))
    }

    /// The signer, its key, and whether the record is bound to `list`'s network, if it is canonical and signed by
    /// `key` in a form `list` takes.
    /// `hybrid`: the key's full form when a key event log made it hybrid (then only a hybrid signature counts).
    pub fn verify(&self, list: &crate::MemberList, hybrid: Option<&crate::sigs::KeySpec>) -> Result<(PublicKey, KemPublic, bool)> {
        let key = parse_key(&self.key)?;
        if fmt_key(&key) != self.key {
            bail!("noncanonical identity key");
        }
        let raw = b64u_decode(&self.mlkem).ok_or_else(|| anyhow!("ML-KEM key is not base64url"))?;
        if b64u(&raw) != self.mlkem {
            bail!("noncanonical ML-KEM key encoding");
        }
        let ek = KemPublic::from_bytes(&raw)?;
        let sig = b64u_decode(&self.sig).ok_or_else(|| anyhow!("bad ML-KEM key signature"))?;
        let bound = match hybrid.filter(|h| h.id() == key) {
            Some(spec) => list.forms().find(|n| spec.verify(crate::sigs::AGENT_TAG, &self.bytes(*n), &sig)).map(|n| n.is_some()),
            None => list.signed_by(&key, &sig, |n| self.bytes(n)),
        }.ok_or_else(|| anyhow!("ML-KEM key signature does not verify"))?;
        Ok((key, ek, bound))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    fn sha256(b: &[u8]) -> String {
        use sha2::{Digest, Sha256};
        format!("{:x}", Sha256::digest(b))
    }

    fn vectors() -> serde_json::Value {
        serde_json::from_str(include_str!("../tests/data/mlkem1024_acvp.json")).unwrap()
    }

    /// NIST ACVP ML-KEM-1024 known answers: key generation from (d, z), encapsulation with m, decapsulation of valid
    /// and modified ciphertexts (implicit rejection), and the encapsulation key check.
    #[test]
    #[allow(deprecated)]
    fn acvp_known_answers() {
        use ml_kem::ExpandedKeyEncoding;
        let v = vectors();
        let keygen = v["keygen"].as_array().unwrap();
        assert!(!keygen.is_empty());
        for t in keygen {
            let mut dz = [0u8; 64];
            dz[..32].copy_from_slice(&hex(t["d"].as_str().unwrap()));
            dz[32..].copy_from_slice(&hex(t["z"].as_str().unwrap()));
            let sk = KemSecret::from_dz(&dz);
            assert_eq!(sha256(sk.public().bytes()), t["ek_sha256"].as_str().unwrap(), "keygen ek {}", t["tcId"]);
            assert_eq!(sha256(&sk.inner().to_expanded_bytes()), t["dk_sha256"].as_str().unwrap(), "keygen dk {}", t["tcId"]);
        }
        for t in v["encap"].as_array().unwrap() {
            let ek = KemPublic::from_bytes(&hex(t["ek"].as_str().unwrap())).unwrap();
            let m: [u8; 32] = hex(t["m"].as_str().unwrap()).try_into().unwrap();
            let (c, k) = ek.encapsulate_with(&m);
            assert_eq!(sha256(&c), t["c_sha256"].as_str().unwrap(), "encap c {}", t["tcId"]);
            assert_eq!(k.to_vec(), hex(t["k"].as_str().unwrap()), "encap k {}", t["tcId"]);
        }
        let decap = v["decap"].as_array().unwrap();
        assert!(decap.iter().any(|t| t["reason"] == "modified ciphertext"));
        for t in decap {
            let dk = DecapsulationKey::<MlKem1024>::from_expanded_bytes(
                &Array::try_from(hex(t["dk"].as_str().unwrap()).as_slice()).unwrap()).unwrap();
            let k = dk.decapsulate_slice(&hex(t["c"].as_str().unwrap())).unwrap();
            assert_eq!(k.to_vec(), hex(t["k"].as_str().unwrap()), "decap {} ({})", t["tcId"], t["reason"]);
        }
        let checks = v["ek_check"].as_array().unwrap();
        assert!(checks.iter().any(|t| t["testPassed"] == false) && checks.iter().any(|t| t["testPassed"] == true));
        for t in checks {
            let ok = KemPublic::from_bytes(&hex(t["ek"].as_str().unwrap())).is_ok();
            assert_eq!(ok, t["testPassed"].as_bool().unwrap(), "ek check {} ({})", t["tcId"], t["reason"]);
        }
    }

    /// Against AWS-LC's ML-KEM-1024: each side encapsulates to the other's key and the secrets agree.
    #[test]
    #[allow(deprecated)]
    fn interoperates_with_aws_lc() {
        use aws_lc_rs::kem::{Ciphertext, DecapsulationKey as AwsDk, EncapsulationKey as AwsEk, ML_KEM_1024};
        use ml_kem::ExpandedKeyEncoding;
        for _ in 0..8 {
            // AWS-LC key, encapsulated to here.
            let aws = AwsDk::generate(&ML_KEM_1024).unwrap();
            let ek_bytes = aws.encapsulation_key().unwrap().key_bytes().unwrap();
            let ek = KemPublic::from_bytes(ek_bytes.as_ref()).unwrap();
            let (c, k) = ek.encapsulate();
            let theirs = aws.decapsulate(Ciphertext::from(&c[..])).unwrap();
            assert_eq!(theirs.as_ref(), &k[..]);
            // Our key, encapsulated by AWS-LC.
            let ours = KemSecret::derive(IDENTITY_CONTEXT, &crate::random_bytes::<32>());
            let aws_ek = AwsEk::new(&ML_KEM_1024, ours.public().bytes()).unwrap();
            let (c, k) = aws_ek.encapsulate().unwrap();
            let c: [u8; CT_LEN] = c.as_ref().try_into().unwrap();
            assert_eq!(&ours.decapsulate(&c)[..], k.as_ref());
            // Our expanded decapsulation key loads in AWS-LC and opens our own ciphertexts.
            let expanded = ours.inner().to_expanded_bytes();
            let aws_dk = AwsDk::new(&ML_KEM_1024, expanded.as_slice()).unwrap();
            let (c, k) = ours.public().encapsulate();
            assert_eq!(aws_dk.decapsulate(Ciphertext::from(&c[..])).unwrap().as_ref(), &k[..]);
            // A ciphertext for another key: both reject implicitly with the same pseudorandom secret.
            let (other, _) = KemSecret::random().public().encapsulate();
            assert_eq!(aws_dk.decapsulate(Ciphertext::from(&other[..])).unwrap().as_ref(), &ours.decapsulate(&other)[..]);
        }
    }

    #[test]
    fn derivation_is_deterministic_and_separated_by_role() {
        let seed = Seed::generate();
        assert_eq!(seed.kem().public(), seed.kem().public());
        assert_ne!(seed.kem().public(), KemSecret::derive(EPOCH_CONTEXT, seed.bytes()).public());
        assert_ne!(seed.kem().public(), Seed::generate().kem().public());
        let mut l = crate::members::tests::list(&[], &[&Seed::generate()]);
        let r = seed.kem_record(Some(&l.network));
        assert_eq!(r.verify(&l, None).unwrap(), (seed.public(), seed.kem().public(), true));
        // Another identity's key under this one's name, or a changed key, does not verify.
        let mut forged = Seed::generate().kem_record(Some(&l.network));
        forged.key = r.key.clone();
        assert!(forged.verify(&l, None).is_err());
        let mut changed = r.clone();
        changed.mlkem = b64u(Seed::generate().kem().public().bytes());
        assert!(changed.verify(&l, None).is_err());
        // Bound to one network: refused on another. v1: taken until network_bound_only.
        let mut other = l.clone();
        other.network = b64u(&crate::random_bytes::<32>());
        assert!(r.verify(&other, None).is_err());
        assert!(!seed.kem_record(None).verify(&l, None).unwrap().2);
        l.network_bound_only = true;
        assert!(seed.kem_record(None).verify(&l, None).is_err() && r.verify(&l, None).is_ok());
        // A key a log made hybrid: only a hybrid-signed record counts.
        let spec = crate::sigs::KeyPair::new(seed.clone(), crate::sigs::SUITE_HYBRID).unwrap().spec();
        let h = IdentityKem::issue(&seed, true, Some(&l.network));
        assert!(h.verify(&l, Some(&spec)).is_ok() && r.verify(&l, Some(&spec)).is_err() && h.verify(&l, None).is_err());
        assert!(KemPublic::from_bytes(&[0u8; 100]).is_err());
    }
}
