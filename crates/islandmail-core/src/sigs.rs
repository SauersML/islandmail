//! Signature suites for identity keys in key event logs (`kel`): Ed25519 alone (suite 1), or hybrid Ed25519 +
//! ML-DSA-65 (suite 2, FIPS 204, pure, hedged, with a context string). A key is always one 32-byte seed; the ML-DSA-65
//! key of a hybrid identity is generated from the FIPS 204 seed `xi = BLAKE3 derive_key("islandmail v4 mldsa65 seed",
//! seed)`, so the seed's X25519, ML-KEM and ML-DSA keys are unrelated. The Ed25519 public key stays the key id.
//!
//! A hybrid signature is `Ed25519(m) || ML-DSA-65.Sign(m, ctx = tag)` over `m = PAE("islandmail/hybrid-sig/v1", tag,
//! KeySpec, msg)`, and both halves must verify with the keys of the one KeySpec: there is no "either" mode. Because the
//! Ed25519 half signs `m`, which starts with the hybrid tag and holds the full KeySpec, it is never a valid classical
//! signature (`tag || "\n" || msg`) under any tag.

use anyhow::{anyhow, bail, ensure, Result};
use ml_dsa::{EncodedVerifyingKey, MlDsa65, Signature as MlDsaSignature, SigningKey as MlDsaSigningKey,
             VerifyingKey as MlDsaVerifyingKey, B32};
use zeroize::Zeroizing;

use crate::keys::{self, fmt_key, PublicKey, Seed};
use crate::paseto::pae;
use crate::{b64u, b64u_decode};

pub const SUITE_ED25519: u8 = 1;
pub const SUITE_HYBRID: u8 = 2;
pub const MLDSA_PK_LEN: usize = 1952;
pub const MLDSA_SIG_LEN: usize = 3309;
pub const ED25519_SPEC_LEN: usize = 33;
pub const HYBRID_SPEC_LEN: usize = 1 + 32 + MLDSA_PK_LEN;
pub const ED25519_SIG_LEN: usize = 64;
pub const HYBRID_SIG_LEN: usize = 64 + MLDSA_SIG_LEN;

/// The ML-DSA-65 key generation seed of an identity seed.
pub const MLDSA_SEED_CONTEXT: &str = "islandmail v4 mldsa65 seed";
const HYBRID_SIG_TAG: &[u8] = b"islandmail/hybrid-sig/v1";
const HYBRID_TEXT: &str = "hyb65:";

/// A public key with its suite: `suite u8 | ed25519_pk 32 | [ mldsa65_pk 1952 ]`.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct KeySpec {
    ed: PublicKey,
    mldsa: Option<Box<[u8]>>,
}

impl std::fmt::Debug for KeySpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.mldsa {
            None => write!(f, "KeySpec({})", fmt_key(&self.ed)),
            Some(_) => write!(f, "KeySpec(hybrid {})", fmt_key(&self.ed)),
        }
    }
}

impl KeySpec {
    pub fn ed25519(key: PublicKey) -> KeySpec {
        KeySpec { ed: key, mldsa: None }
    }

    pub fn suite(&self) -> u8 {
        if self.mldsa.is_some() { SUITE_HYBRID } else { SUITE_ED25519 }
    }

    /// The key id: the Ed25519 public key, as every 32-byte `PublicKey` in islandmail.
    pub fn id(&self) -> PublicKey {
        self.ed
    }

    pub fn is_hybrid(&self) -> bool {
        self.mldsa.is_some()
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.encoded_len());
        out.push(self.suite());
        out.extend_from_slice(&self.ed);
        if let Some(m) = &self.mldsa {
            out.extend_from_slice(m);
        }
        out
    }

    pub fn encoded_len(&self) -> usize {
        if self.mldsa.is_some() { HYBRID_SPEC_LEN } else { ED25519_SPEC_LEN }
    }

    /// Reads one KeySpec from the front of `b`; returns it and the bytes it used. Refuses unknown suites and
    /// non-canonical Ed25519 keys (as `cert::canonical_key`: a valid, canonically encoded, prime-order point).
    pub fn decode_prefix(b: &[u8]) -> Result<(KeySpec, usize)> {
        let suite = *b.first().ok_or_else(|| anyhow!("key spec is empty"))?;
        let len = match suite {
            SUITE_ED25519 => ED25519_SPEC_LEN,
            SUITE_HYBRID => HYBRID_SPEC_LEN,
            s => bail!("unknown key suite {s}"),
        };
        ensure!(b.len() >= len, "key spec is truncated");
        let ed: PublicKey = b[1..33].try_into().expect("32 bytes");
        keys::x25519_public(&ed)?;
        let mldsa = (suite == SUITE_HYBRID).then(|| b[33..len].to_vec().into_boxed_slice());
        Ok((KeySpec { ed, mldsa }, len))
    }

    pub fn decode(b: &[u8]) -> Result<KeySpec> {
        let (k, n) = Self::decode_prefix(b)?;
        ensure!(n == b.len(), "trailing bytes after the key spec");
        Ok(k)
    }

    /// `ed25519:<b64u 32>` for an Ed25519 key, `hyb65:<b64u 1985>` (the whole KeySpec) for a hybrid one.
    pub fn to_text(&self) -> String {
        match self.mldsa {
            None => fmt_key(&self.ed),
            Some(_) => format!("{HYBRID_TEXT}{}", b64u(&self.encode())),
        }
    }

    pub fn from_text(s: &str) -> Result<KeySpec> {
        if let Some(raw) = s.strip_prefix(HYBRID_TEXT) {
            let b = b64u_decode(raw).ok_or_else(|| anyhow!("key is not base64url"))?;
            ensure!(b64u(&b) == raw, "key is not canonical base64url");
            let k = KeySpec::decode(&b)?;
            ensure!(k.is_hybrid(), "hyb65: key with a non-hybrid suite");
            return Ok(k);
        }
        let ed = crate::cert::canonical_key(s)?;
        keys::x25519_public(&ed)?;
        Ok(KeySpec::ed25519(ed))
    }

    /// Whether `sig` is this key's signature over `msg` under `tag`. A hybrid key needs both halves.
    pub fn verify(&self, tag: &[u8], msg: &[u8], sig: &[u8]) -> bool {
        match &self.mldsa {
            None => keys::verify(&self.ed, &classical_message(tag, msg), sig),
            Some(pk) => {
                if sig.len() != HYBRID_SIG_LEN || tag.len() > 255 {
                    return false;
                }
                let m = hybrid_message(tag, self, msg);
                let ed_ok = keys::verify(&self.ed, &m, &sig[..64]);
                let Ok(enc) = EncodedVerifyingKey::<MlDsa65>::try_from(&pk[..]) else { return false };
                let vk = MlDsaVerifyingKey::<MlDsa65>::decode(&enc);
                let Ok(s) = MlDsaSignature::<MlDsa65>::try_from(&sig[64..]) else { return false };
                // Both halves, always both computed (no early exit telling which failed).
                let pq_ok = vk.verify_with_context(&m, tag, &s);
                ed_ok & pq_ok
            }
        }
    }

    /// The length of a signature by this key.
    pub fn sig_len(&self) -> usize {
        if self.mldsa.is_some() { HYBRID_SIG_LEN } else { ED25519_SIG_LEN }
    }
}

/// What a classical (suite 1) signature signs: `tag || "\n" || msg`, the scheme every islandmail signature uses.
fn classical_message(tag: &[u8], msg: &[u8]) -> Vec<u8> {
    [tag, b"\n", msg].concat()
}

fn hybrid_message(tag: &[u8], spec: &KeySpec, msg: &[u8]) -> Vec<u8> {
    pae(&[HYBRID_SIG_TAG, tag, &spec.encode(), msg])
}

/// The tag of agent signatures (envelopes, tokens, certify proofs) by a hybrid key. An Ed25519 key signs those bytes
/// themselves, as before key event logs.
pub const AGENT_TAG: &[u8] = b"islandmail/agent/v1";

/// An agent's signature over `msg` with its current key: Ed25519 alone, or hybrid when its log made the key hybrid.
pub fn agent_sign(seed: &Seed, hybrid: bool, msg: &[u8]) -> Vec<u8> {
    if hybrid {
        KeyPair::new(seed.clone(), SUITE_HYBRID).expect("hybrid key from a seed").sign(AGENT_TAG, msg)
    } else {
        seed.sign(msg).to_vec()
    }
}

/// A private identity key of either suite: the 32-byte seed and its suite. Never printed.
#[derive(Clone)]
pub struct KeyPair {
    seed: Seed,
    mldsa: Option<std::sync::Arc<MlDsaSigningKey<MlDsa65>>>,
}

impl std::fmt::Debug for KeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "KeyPair({:?})", self.spec())
    }
}

/// FIPS 204 `xi` for an identity seed.
pub fn mldsa_xi(seed: &Seed) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(blake3::derive_key(MLDSA_SEED_CONTEXT, seed.bytes()))
}

impl KeyPair {
    pub fn new(seed: Seed, suite: u8) -> Result<KeyPair> {
        let mldsa = match suite {
            SUITE_ED25519 => None,
            SUITE_HYBRID => {
                let xi = mldsa_xi(&seed);
                Some(std::sync::Arc::new(MlDsaSigningKey::<MlDsa65>::from_seed(&B32::from(*xi))))
            }
            s => bail!("unknown key suite {s}"),
        };
        Ok(KeyPair { seed, mldsa })
    }

    pub fn ed25519(seed: Seed) -> KeyPair {
        KeyPair { seed, mldsa: None }
    }

    pub fn generate(suite: u8) -> Result<KeyPair> {
        Self::new(Seed::generate(), suite)
    }

    pub fn seed(&self) -> &Seed {
        &self.seed
    }

    pub fn suite(&self) -> u8 {
        if self.mldsa.is_some() { SUITE_HYBRID } else { SUITE_ED25519 }
    }

    pub fn spec(&self) -> KeySpec {
        let mldsa = self.mldsa.as_ref().map(|k| {
            let enc: Vec<u8> = k.expanded_key().verifying_key().encode().to_vec();
            enc.into_boxed_slice()
        });
        KeySpec { ed: self.seed.public(), mldsa }
    }

    /// `sign(key, tag, msg)`: hedged ML-DSA (fresh randomness) for a hybrid key.
    pub fn sign(&self, tag: &[u8], msg: &[u8]) -> Vec<u8> {
        self.sign_with_rnd(tag, msg, &crate::random_bytes())
    }

    /// As `sign`, with the ML-DSA randomness given: all zero is FIPS 204's deterministic variant (test vectors only).
    pub fn sign_with_rnd(&self, tag: &[u8], msg: &[u8], rnd: &[u8; 32]) -> Vec<u8> {
        match &self.mldsa {
            None => self.seed.sign(&classical_message(tag, msg)).to_vec(),
            Some(k) => {
                assert!(tag.len() <= 255, "FIPS 204 context strings are at most 255 bytes");
                let spec = self.spec();
                let m = hybrid_message(tag, &spec, msg);
                let mut out = self.seed.sign(&m).to_vec();
                // ML-DSA.Sign with context: M' = 0 || |ctx| || ctx || M (FIPS 204 Algorithm 2), hedged with `rnd`.
                let s = k.expanded_key().sign_internal(&[&[0, tag.len() as u8], tag, &m], &B32::from(*rnd));
                out.extend_from_slice(&s.encode());
                out
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ml_dsa::{EncodedSignature, ExpandedSigningKey, ExpandedSigningKeyBytes};
    use sha2::{Digest, Sha256};

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    fn sha256(b: &[u8]) -> String {
        Sha256::digest(b).iter().map(|x| format!("{x:02x}")).collect()
    }

    fn vectors() -> serde_json::Value {
        serde_json::from_str(include_str!("../tests/data/mldsa65_acvp.json")).unwrap()
    }

    /// NIST ACVP ML-DSA-65 known answers: key generation from xi, hedged signing with a context (external interface,
    /// pure), and verification of valid and modified signatures.
    #[test]
    #[allow(deprecated)] // the expanded key form: ACVP gives signing keys only expanded
    fn acvp_known_answers() {
        let v = vectors();
        for t in v["keygen"].as_array().unwrap() {
            let xi: [u8; 32] = hex(t["seed"].as_str().unwrap()).try_into().unwrap();
            let k = MlDsaSigningKey::<MlDsa65>::from_seed(&B32::from(xi));
            assert_eq!(sha256(&k.expanded_key().verifying_key().encode()), t["pk_sha256"].as_str().unwrap().to_lowercase(), "{}", t["tcId"]);
            assert_eq!(sha256(&k.expanded_key().to_expanded()), t["sk_sha256"].as_str().unwrap().to_lowercase(), "{}", t["tcId"]);
        }
        for t in v["siggen"].as_array().unwrap() {
            let sk = hex(t["sk"].as_str().unwrap());
            let sk = ExpandedSigningKey::<MlDsa65>::from_expanded(&ExpandedSigningKeyBytes::<MlDsa65>::try_from(&sk[..]).unwrap());
            assert_eq!(sha256(&sk.verifying_key().encode()), t["pk_sha256"].as_str().unwrap().to_lowercase());
            let (msg, ctx) = (hex(t["message"].as_str().unwrap()), hex(t["context"].as_str().unwrap()));
            let rnd: [u8; 32] = hex(t["rnd"].as_str().unwrap()).try_into().unwrap();
            let s = sk.sign_internal(&[&[0, ctx.len() as u8], &ctx, &msg], &B32::from(rnd));
            assert_eq!(sha256(&s.encode()), t["signature_sha256"].as_str().unwrap().to_lowercase(), "{}", t["tcId"]);
            assert!(sk.verifying_key().verify_with_context(&msg, &ctx, &s));
        }
        let mut outcomes = (0, 0);
        for t in v["sigver"].as_array().unwrap() {
            let pk = hex(t["pk"].as_str().unwrap());
            let vk = MlDsaVerifyingKey::<MlDsa65>::decode(&EncodedVerifyingKey::<MlDsa65>::try_from(&pk[..]).unwrap());
            let (msg, ctx, sig) = (hex(t["message"].as_str().unwrap()), hex(t["context"].as_str().unwrap()),
                                   hex(t["signature"].as_str().unwrap()));
            let ok = EncodedSignature::<MlDsa65>::try_from(&sig[..]).ok().and_then(|e| MlDsaSignature::<MlDsa65>::decode(&e))
                .is_some_and(|s| vk.verify_with_context(&msg, &ctx, &s));
            assert_eq!(ok, t["passed"].as_bool().unwrap(), "{}: {}", t["tcId"], t["reason"]);
            if ok { outcomes.0 += 1 } else { outcomes.1 += 1 }
        }
        assert!(outcomes.0 > 0 && outcomes.1 > 0);
    }

    #[test]
    fn hybrid_signatures_need_both_halves_and_never_pass_as_classical() {
        let h = KeyPair::generate(SUITE_HYBRID).unwrap();
        let spec = h.spec();
        assert_eq!(spec.encode().len(), HYBRID_SPEC_LEN);
        assert_eq!(KeySpec::decode(&spec.encode()).unwrap(), spec);
        assert_eq!(KeySpec::from_text(&spec.to_text()).unwrap(), spec);
        let (tag, msg) = (b"islandmail/test/v1".as_slice(), b"hello".as_slice());
        let sig = h.sign(tag, msg);
        assert_eq!(sig.len(), HYBRID_SIG_LEN);
        assert!(spec.verify(tag, msg, &sig));
        assert!(!spec.verify(b"islandmail/other/v1", msg, &sig));
        assert!(!spec.verify(tag, b"hellO", &sig));
        // Hedged: two signatures of one message differ, both verify.
        let sig2 = h.sign(tag, msg);
        assert_ne!(sig, sig2);
        assert!(spec.verify(tag, msg, &sig2));
        // The Ed25519 half alone, the ML-DSA half alone, or a half replaced by zeros.
        assert!(!spec.verify(tag, msg, &sig[..64]));
        assert!(!spec.verify(tag, msg, &sig[64..]));
        let mut no_pq = sig.clone();
        no_pq[64..].fill(0);
        assert!(!spec.verify(tag, msg, &no_pq));
        let mut no_ed = sig.clone();
        no_ed[..64].fill(0);
        assert!(!spec.verify(tag, msg, &no_ed));
        // Halves swapped between two messages.
        let other = h.sign(tag, b"other");
        let mixed = [&sig[..64], &other[64..]].concat();
        assert!(!spec.verify(tag, msg, &mixed) && !spec.verify(tag, b"other", &mixed));
        let mixed = [&other[..64], &sig[64..]].concat();
        assert!(!spec.verify(tag, msg, &mixed) && !spec.verify(tag, b"other", &mixed));
        // The Ed25519 half replayed as a classical signature by the same key id, under the tag or the hybrid tag.
        let classical = KeySpec::ed25519(spec.id());
        assert!(!classical.verify(tag, msg, &sig[..64]));
        assert!(!classical.verify(HYBRID_SIG_TAG, msg, &sig[..64]));
        // A classical signature by the same seed is not a hybrid signature.
        let c = KeyPair::ed25519(h.seed().clone());
        assert_eq!(c.spec().id(), spec.id());
        assert!(!spec.verify(tag, msg, &c.sign(tag, msg)));
        assert!(c.spec().verify(tag, msg, &c.sign(tag, msg)));
        // A hybrid KeySpec with another ML-DSA key and the same Ed25519 key: the signature does not carry over.
        let mut swapped = spec.encode();
        swapped[33..].copy_from_slice(&KeyPair::generate(SUITE_HYBRID).unwrap().spec().encode()[33..]);
        assert!(!KeySpec::decode(&swapped).unwrap().verify(tag, msg, &sig));
    }

    #[test]
    fn key_specs_are_canonical() {
        let e = KeyPair::generate(SUITE_ED25519).unwrap().spec();
        assert_eq!(e.encode().len(), ED25519_SPEC_LEN);
        assert_eq!(KeySpec::from_text(&e.to_text()).unwrap(), e);
        assert!(KeySpec::decode(&[3; 33]).is_err());
        assert!(KeySpec::decode(&[&e.encode()[..], &[0]].concat()).is_err());
        assert!(KeySpec::decode(&e.encode()[..32]).is_err());
        let mut alias = e.encode();
        alias[32] ^= 0x80; // the other sign encoding of the same X25519 image
        assert!(KeySpec::decode(&alias).is_err() || KeySpec::decode(&alias).unwrap() != e);
        // A hybrid spec under the ed25519: text, or an Ed25519 spec under hyb65:, is refused.
        assert!(KeySpec::from_text(&format!("{HYBRID_TEXT}{}", b64u(&e.encode()))).is_err());
        // xi is derived under its own context: unrelated to the ML-KEM seed of the same identity seed.
        let s = Seed::generate();
        assert_ne!(*mldsa_xi(&s), blake3::derive_key(crate::kem::IDENTITY_CONTEXT, s.bytes()));
    }

    #[test]
    fn text_and_binary_specs_refuse_the_same_keys() {
        let bad = [0xffu8; 32];
        let mut spec = vec![SUITE_ED25519];
        spec.extend_from_slice(&bad);
        assert_eq!(KeySpec::from_text(&fmt_key(&bad)).is_err(), KeySpec::decode(&spec).is_err());
        assert!(KeySpec::decode(&spec).is_err(), "not a curve point");
    }
}
