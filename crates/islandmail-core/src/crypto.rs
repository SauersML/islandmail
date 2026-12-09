//! Body encryption. A fresh 32-byte content key encrypts the padded body (XChaCha20-Poly1305, random 24-byte nonce,
//! the envelope's public fields as associated data), and is wrapped once per recipient. One ephemeral X25519 key per
//! envelope either way; each wrap is ChaCha20-Poly1305 with a zero nonce (each wrap key is used once) and is labelled
//! only by a 16-byte tag derived with its wrap key, so the recipient finds its slot and no one else learns whose it is.
//! The slot count is padded to a power of two with slots that look like real ones, and slots are ordered by tag.
//!
//! - v1 (classical): wrap key = BLAKE3-derive_key("islandmail v1 key wrap", epk || recipient_x || shared), tag the same
//!   under "islandmail v1 wrap tag"; the recipient's X25519 key is the wrap's AD.
//! - v2 (hybrid, post-quantum): per recipient also one ML-KEM-1024 encapsulation to its encapsulation key ek, and
//!   ss = BLAKE3-derive_key("islandmail v2 hybrid wrap", epk || recipient_x || H(ek) || kem_ct || x_shared ||
//!   kem_shared) (every input fixed length); wrap key = derive_key("islandmail v2 key wrap", ss), tag =
//!   derive_key("islandmail v2 wrap tag", ss)[..16]; AD = recipient_x || H(ek). The slot carries kem_ct. A recipient
//!   decapsulates every slot (ML-KEM's implicit rejection turns another key's ciphertext into an unrelated secret, in
//!   the same time) and keeps the one whose tag matches, so finding one's slot needs no label anyone else can link.
//!   Padding slots carry an encapsulation to a throwaway key (uniform bytes would not do: real ML-KEM ciphertexts are
//!   compressed coefficients, measurably non-uniform), a random tag and random wrap bytes. A v2 envelope has v2 slots
//!   only: it can be opened only by breaking both X25519 and ML-KEM-1024.

use anyhow::{anyhow, bail, Result};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, XChaCha20Poly1305};
use x25519_dalek::{PublicKey as XPublic, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

use crate::kem::{KemPublic, KemSecret, CT_LEN, EPOCH_CONTEXT};
use crate::keys::{x25519_public, PublicKey, Seed};

const WRAP_CONTEXT: &str = "islandmail v1 key wrap";
const TAG_CONTEXT: &str = "islandmail v1 wrap tag";
pub const TAG_LEN: usize = 16;
/// A wrapped content key: 32 bytes + 16-byte tag.
pub const WRAP_LEN: usize = 48;
const V2_HYBRID_CONTEXT: &str = "islandmail v2 hybrid wrap";
const V2_WRAP_CONTEXT: &str = "islandmail v2 key wrap";
const V2_TAG_CONTEXT: &str = "islandmail v2 wrap tag";
/// Fewest wrap slots a reader accepts (what earlier builds wrote).
pub const MIN_SLOTS: usize = 2;
/// Fewest wrap slots this build writes: an audience of one to four keys (a DM, a reply, a small room) looks the same.
pub const WRITE_SLOTS: usize = 4;

#[derive(Clone, Debug, PartialEq)]
pub struct Wrapped {
    /// Opaque label: only the holder of the recipient key can recompute it.
    pub tag: [u8; TAG_LEN],
    /// The content key under that recipient's wrap key (or random bytes in a padding slot).
    pub k: Vec<u8>,
    /// v2: the ML-KEM-1024 ciphertext (CT_LEN bytes; to a throwaway key in a padding slot). Empty in v1.
    pub c: Vec<u8>,
}

/// A v2 recipient: its X25519 key and its ML-KEM-1024 key. A sender without the ML-KEM key cannot write v2 to it.
#[derive(Clone, Debug)]
pub struct Target {
    pub x: [u8; 32],
    pub kem: Option<KemPublic>,
}

/// Whose seed a local key is: an identity's (agent or node), or a node's per-epoch encryption seed. Both open v1 the
/// same way (X25519 from the seed); their ML-KEM keys come from different derivations (`kem`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Identity,
    Epoch,
}

/// A key this host opens envelopes with. Its ML-KEM key is derived once, on first use, and shared by clones: a host
/// keeps its opening keys and trial-decapsulates every v2 slot with each of them.
#[derive(Clone)]
pub struct OpeningKey {
    pub seed: Seed,
    pub role: Role,
    kem: std::sync::Arc<std::sync::OnceLock<KemSecret>>,
}

impl std::fmt::Debug for OpeningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpeningKey").field("seed", &self.seed).field("role", &self.role).finish_non_exhaustive()
    }
}

impl OpeningKey {
    pub fn identity(seed: &Seed) -> Self {
        OpeningKey { seed: seed.clone(), role: Role::Identity, kem: Default::default() }
    }

    pub fn epoch(seed: &Seed) -> Self {
        OpeningKey { seed: seed.clone(), role: Role::Epoch, kem: Default::default() }
    }

    pub fn kem(&self) -> &KemSecret {
        self.kem.get_or_init(|| match self.role {
            Role::Identity => self.seed.kem(),
            Role::Epoch => KemSecret::derive(EPOCH_CONTEXT, self.seed.bytes()),
        })
    }

    /// What a sender wraps to for this key: its X25519 public key and ML-KEM key.
    pub fn target(&self) -> Target {
        Target { x: x25519_dalek::PublicKey::from(&self.seed.x25519_secret()).to_bytes(), kem: Some(self.kem().public()) }
    }
}

#[derive(Clone, Debug)]
pub struct Sealed {
    /// nonce (24) || ciphertext || tag (16)
    pub ciphertext: Vec<u8>,
    pub epk: [u8; 32],
    pub keys: Vec<Wrapped>,
}

/// (wrap key, tag) for one recipient X25519 key and the shared secret with the ephemeral key.
fn derive(epk: &[u8; 32], recipient_x: &[u8; 32], shared: &[u8; 32]) -> ([u8; 32], [u8; TAG_LEN]) {
    let mut material = [0u8; 96];
    material[..32].copy_from_slice(epk);
    material[32..64].copy_from_slice(recipient_x);
    material[64..].copy_from_slice(shared);
    let k = blake3::derive_key(WRAP_CONTEXT, &material);
    let t = blake3::derive_key(TAG_CONTEXT, &material);
    material.zeroize();
    let mut tag = [0u8; TAG_LEN];
    tag.copy_from_slice(&t[..TAG_LEN]);
    (k, tag)
}

/// The X25519 keys of Ed25519 identity keys, for wrapping to them directly (long-lived keys: no forward secrecy).
pub fn identity_targets(keys: &[PublicKey]) -> Result<Vec<[u8; 32]>> {
    keys.iter().map(x25519_public).collect()
}

pub fn slots_for(n: usize) -> usize {
    n.max(WRITE_SLOTS).next_power_of_two()
}

/// Encrypts `plain` (already padded by the caller) and wraps its key to each X25519 key in `targets`.
pub fn seal(plain: &[u8], ad: &[u8], targets: &[[u8; 32]]) -> Result<Sealed> {
    if targets.is_empty() {
        bail!("no recipient keys");
    }
    let ck = Zeroizing::new(crate::random_bytes::<32>());
    let ciphertext = xseal(&ck, plain, ad)?;

    let esk = StaticSecret::from(crate::random_bytes::<32>());
    let epk = XPublic::from(&esk).to_bytes();
    let mut keys = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for rx in targets {
        if !seen.insert(*rx) {
            continue;
        }
        let shared = esk.diffie_hellman(&XPublic::from(*rx));
        if !shared.was_contributory() {
            bail!("recipient key is low order");
        }
        let (wk, tag) = derive(&epk, rx, shared.as_bytes());
        let wk = Zeroizing::new(wk);
        let k = ChaCha20Poly1305::new((&*wk).into())
            .encrypt(&[0u8; 12].into(), Payload { msg: ck.as_slice(), aad: rx })
            .map_err(|_| anyhow!("wrap failed"))?;
        keys.push(Wrapped { tag, k, c: Vec::new() });
    }
    // Padding slots look like real ones (random tag and bytes); the order is by tag, so it says nothing either.
    while keys.len() < slots_for(seen.len()) {
        keys.push(Wrapped { tag: crate::random_bytes(), k: crate::random_bytes::<WRAP_LEN>().to_vec(), c: Vec::new() });
    }
    keys.sort_by_key(|w| w.tag);
    Ok(Sealed { ciphertext, epk, keys })
}

/// The content key, if one of the wraps is for `me` (its X25519 key: an identity seed's, or a rotating node key's).
pub fn content_key(epk: &[u8; 32], keys: &[Wrapped], me: &Seed) -> Result<Option<[u8; 32]>> {
    let sk = me.x25519_secret();
    let shared = sk.diffie_hellman(&XPublic::from(*epk));
    if !shared.was_contributory() {
        bail!("ephemeral key is low order");
    }
    let rx = XPublic::from(&sk).to_bytes();
    let (wk, tag) = derive(epk, &rx, shared.as_bytes());
    let wk = Zeroizing::new(wk);
    let Some(w) = keys.iter().find(|w| w.tag == tag) else { return Ok(None) };
    let ck = ChaCha20Poly1305::new((&*wk).into())
        .decrypt(&[0u8; 12].into(), Payload { msg: &w.k, aad: &rx })
        .map_err(|_| anyhow!("key unwrap failed"));
    let plain = Zeroizing::new(ck?);
    plain.as_slice().try_into().map(Some).map_err(|_| anyhow!("bad content key"))
}

/// (wrap key, tag) of a v2 slot.
fn derive_v2(epk: &[u8; 32], rx: &[u8; 32], ek_hash: &[u8; 32], kem_ct: &[u8; CT_LEN], x_shared: &[u8; 32],
             kem_shared: &[u8; 32]) -> (Zeroizing<[u8; 32]>, [u8; TAG_LEN]) {
    let mut h = blake3::Hasher::new_derive_key(V2_HYBRID_CONTEXT);
    for part in [&epk[..], &rx[..], &ek_hash[..], &kem_ct[..], &x_shared[..], &kem_shared[..]] {
        h.update(part);
    }
    let ss = Zeroizing::new(*h.finalize().as_bytes());
    let wk = Zeroizing::new(blake3::derive_key(V2_WRAP_CONTEXT, &ss[..]));
    let t = blake3::derive_key(V2_TAG_CONTEXT, &ss[..]);
    let mut tag = [0u8; TAG_LEN];
    tag.copy_from_slice(&t[..TAG_LEN]);
    (wk, tag)
}

fn wrap_ad_v2(rx: &[u8; 32], ek_hash: &[u8; 32]) -> [u8; 64] {
    let mut ad = [0u8; 64];
    ad[..32].copy_from_slice(rx);
    ad[32..].copy_from_slice(ek_hash);
    ad
}

/// Where sealing takes its randomness: the OS, or (tests and fuzzing only) a BLAKE3 stream from a fixed seed.
enum Rand {
    Os,
    #[cfg(any(test, feature = "seeded"))]
    Stream(Box<blake3::OutputReader>),
}

impl Rand {
    fn bytes<const N: usize>(&mut self) -> [u8; N] {
        match self {
            Rand::Os => crate::random_bytes(),
            #[cfg(any(test, feature = "seeded"))]
            Rand::Stream(r) => {
                let mut b = [0u8; N];
                r.fill(&mut b);
                b
            }
        }
    }
}

/// Envelope v2: encrypts `plain` (already padded) and wraps its key to each target with the hybrid wrap. Every target
/// must have an ML-KEM key; v2 has no classical-only slot.
pub fn seal_v2(plain: &[u8], ad: &[u8], targets: &[Target]) -> Result<Sealed> {
    seal_v2_rand(plain, ad, targets, &mut Rand::Os)
}

/// `seal_v2` with every random value drawn from `seed`: the same output each time. For tests and fuzzing only (a
/// fixed seed reuses the content key, nonce, ephemeral key and encapsulation randomness); never for real mail, so
/// it is built only for tests and with the `seeded` feature (the fuzz crate).
#[cfg(any(test, feature = "seeded"))]
pub fn seal_v2_seeded(plain: &[u8], ad: &[u8], targets: &[Target], seed: &[u8; 32]) -> Result<Sealed> {
    let mut h = blake3::Hasher::new_derive_key("islandmail v2 deterministic sealing for tests");
    h.update(seed);
    seal_v2_rand(plain, ad, targets, &mut Rand::Stream(Box::new(h.finalize_xof())))
}

fn seal_v2_rand(plain: &[u8], ad: &[u8], targets: &[Target], rng: &mut Rand) -> Result<Sealed> {
    if targets.is_empty() {
        bail!("no recipient keys");
    }
    let ck = Zeroizing::new(rng.bytes::<32>());
    let ciphertext = xseal_nonce(&ck, plain, ad, &rng.bytes::<24>())?;
    let esk = StaticSecret::from(rng.bytes::<32>());
    let epk = XPublic::from(&esk).to_bytes();
    let mut keys = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for t in targets {
        let kem = t.kem.as_ref().ok_or_else(|| anyhow!("a recipient has no ML-KEM key"))?;
        if !seen.insert((t.x, *kem.hash())) {
            continue;
        }
        let x_shared = esk.diffie_hellman(&XPublic::from(t.x));
        if !x_shared.was_contributory() {
            bail!("recipient key is low order");
        }
        let (c, kem_shared) = kem.encapsulate_with(&Zeroizing::new(rng.bytes::<32>()));
        let (wk, tag) = derive_v2(&epk, &t.x, kem.hash(), &c, x_shared.as_bytes(), &kem_shared);
        let k = ChaCha20Poly1305::new((&*wk).into())
            .encrypt(&[0u8; 12].into(), Payload { msg: ck.as_slice(), aad: &wrap_ad_v2(&t.x, kem.hash()) })
            .map_err(|_| anyhow!("wrap failed"))?;
        keys.push(Wrapped { tag, k, c: c.to_vec() });
    }
    // Padding slots are distributed like real ones: an ML-KEM ciphertext to a fresh key, a uniform tag and wrap.
    while keys.len() < slots_for(seen.len()) {
        let throwaway = KemSecret::from_dz(&Zeroizing::new(rng.bytes::<64>()));
        let (c, _) = throwaway.public().encapsulate_with(&Zeroizing::new(rng.bytes::<32>()));
        keys.push(Wrapped { tag: rng.bytes(), k: rng.bytes::<WRAP_LEN>().to_vec(), c: c.to_vec() });
    }
    keys.sort_by_key(|w| w.tag);
    Ok(Sealed { ciphertext, epk, keys })
}

/// The content key, if one of the v2 slots is for `me`. Every slot is decapsulated and checked (no early exit), so
/// the time taken does not depend on which slot, if any, is ours.
pub fn content_key_v2(epk: &[u8; 32], keys: &[Wrapped], me: &OpeningKey) -> Result<Option<[u8; 32]>> {
    use subtle::ConstantTimeEq;
    let sk = me.seed.x25519_secret();
    let x_shared = sk.diffie_hellman(&XPublic::from(*epk));
    if !x_shared.was_contributory() {
        bail!("ephemeral key is low order");
    }
    let rx = XPublic::from(&sk).to_bytes();
    let kem = me.kem();
    let ek = kem.public();
    let mut found: Option<(usize, Zeroizing<[u8; 32]>)> = None;
    for (i, w) in keys.iter().enumerate() {
        let c: &[u8; CT_LEN] = w.c.as_slice().try_into().map_err(|_| anyhow!("bad slot ciphertext"))?;
        let kem_shared = kem.decapsulate(c);
        let (wk, tag) = derive_v2(epk, &rx, ek.hash(), c, x_shared.as_bytes(), &kem_shared);
        let hit = bool::from(tag[..].ct_eq(&w.tag[..]));
        if hit && found.is_none() {
            found = Some((i, wk));
        }
    }
    let Some((i, wk)) = found else { return Ok(None) };
    let ck = ChaCha20Poly1305::new((&*wk).into())
        .decrypt(&[0u8; 12].into(), Payload { msg: &keys[i].k, aad: &wrap_ad_v2(&rx, ek.hash()) })
        .map_err(|_| anyhow!("key unwrap failed"));
    let plain = Zeroizing::new(ck?);
    plain.as_slice().try_into().map(Some).map_err(|_| anyhow!("bad content key"))
}

/// nonce (24, random) || XChaCha20-Poly1305 of `plain`: bodies and attachment blobs.
fn xseal(key: &[u8; 32], plain: &[u8], ad: &[u8]) -> Result<Vec<u8>> {
    xseal_nonce(key, plain, ad, &crate::random_bytes::<24>())
}

fn xseal_nonce(key: &[u8; 32], plain: &[u8], ad: &[u8], nonce: &[u8; 24]) -> Result<Vec<u8>> {
    let ct = XChaCha20Poly1305::new(key.into())
        .encrypt(nonce.into(), Payload { msg: plain, aad: ad })
        .map_err(|_| anyhow!("encrypt failed"))?;
    Ok([&nonce[..], &ct].concat())
}

/// nonce (24, random) || XChaCha20-Poly1305 of `plain` under `key` with `ad`: what `decrypt` opens (a node's local
/// store key over the content keys it keeps).
pub fn encrypt(key: &[u8; 32], plain: &[u8], ad: &[u8]) -> Result<Vec<u8>> {
    xseal(key, plain, ad)
}

/// Opens `xseal` output; `what` names it in errors. Bodies also open this way with a key from a key grant.
pub fn decrypt(ciphertext: &[u8], ad: &[u8], key: &[u8; 32], what: &str) -> Result<Vec<u8>> {
    if ciphertext.len() < 24 + 16 {
        bail!("{what} too short");
    }
    let (nonce, body) = ciphertext.split_at(24);
    XChaCha20Poly1305::new(key.into())
        .decrypt(nonce.into(), Payload { msg: body, aad: ad })
        .map_err(|_| anyhow!("{what} decrypt failed"))
}

/* Padding */

/// Size buckets below the chunked range.
pub const BUCKETS: [usize; 4] = [1 << 10, 4 << 10, 16 << 10, 64 << 10];
/// Envelope bodies over 64 KiB grow in 64 KiB steps; attachments over 64 KiB in 1 MiB steps.
pub const BODY_CHUNK: usize = 64 << 10;
pub const BLOB_CHUNK: usize = 1 << 20;

/// The padded size of `n` bytes of data (plus its 4-byte length prefix).
pub const fn padded_len(n: usize, chunk: usize) -> usize {
    let n = n + 4;
    let mut i = 0;
    while i < BUCKETS.len() {
        if n <= BUCKETS[i] {
            return BUCKETS[i];
        }
        i += 1;
    }
    n.div_ceil(chunk) * chunk
}

/// Whether `len` is a size `pad` can produce.
pub fn is_padded_len(len: usize, chunk: usize) -> bool {
    BUCKETS.contains(&len) || (len > BUCKETS[3] && len.is_multiple_of(chunk))
}

/// u32 length || data || zeros, to a bucket.
pub fn pad(data: &[u8], chunk: usize) -> Result<Vec<u8>> {
    let len = u32::try_from(data.len()).map_err(|_| anyhow!("too large to pad"))?;
    let mut out = Vec::with_capacity(padded_len(data.len(), chunk));
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(data);
    out.resize(padded_len(data.len(), chunk), 0);
    Ok(out)
}

pub fn unpad(padded: &[u8]) -> Result<&[u8]> {
    let n = padded.get(..4).map(|b| u32::from_le_bytes(b.try_into().unwrap()) as usize).ok_or_else(|| anyhow!("padding too short"))?;
    let data = padded.get(4..4 + n).ok_or_else(|| anyhow!("bad padding length"))?;
    if padded[4 + n..].iter().any(|&b| b != 0) {
        bail!("bad padding");
    }
    Ok(data)
}

const BLOB_AD: &[u8] = b"islandmail/blob/v1";

/// An attachment: its own random key (carried inside the envelope body, so it is wrapped like the body), nonce (24)
/// || XChaCha20-Poly1305 ciphertext of the padded bytes. The blob id is hex BLAKE3 of the result.
pub fn seal_blob(plain: &[u8]) -> Result<(Vec<u8>, [u8; 32])> {
    let key: [u8; 32] = crate::random_bytes();
    Ok((xseal(&key, &pad(plain, BLOB_CHUNK)?, BLOB_AD)?, key))
}

pub fn open_blob(blob: &[u8], key: &[u8; 32]) -> Result<Vec<u8>> {
    Ok(unpad(&decrypt(blob, BLOB_AD, key, "blob")?)?.to_vec())
}

/// The stored size of an attachment of `n` bytes: padded, plus nonce and tag.
pub const fn blob_len(n: usize) -> usize {
    padded_len(n, BLOB_CHUNK) + 24 + 16
}

#[cfg(test)]
mod tests {
    #[test]
    fn blob_roundtrip() {
        let (b, k) = super::seal_blob(b"file bytes").unwrap();
        assert_eq!(super::open_blob(&b, &k).unwrap(), b"file bytes");
        let mut bad = b.clone();
        bad[30] ^= 1;
        assert!(super::open_blob(&bad, &k).is_err());
    }

    use super::*;

    fn open(ct: &[u8], ad: &[u8], epk: &[u8; 32], keys: &[Wrapped], me: &Seed) -> Result<Option<Vec<u8>>> {
        content_key(epk, keys, me)?.map(|ck| decrypt(ct, ad, &ck, "body")).transpose()
    }

    #[test]
    fn only_wrapped_recipients_open_and_slots_say_nothing() {
        let (a, b, c) = (Seed::generate(), Seed::generate(), Seed::generate());
        let targets = identity_targets(&[a.public(), b.public()]).unwrap();
        let s = seal(b"hello", b"hdr", &targets).unwrap();
        assert_eq!(s.keys.len(), 4);
        assert_eq!(open(&s.ciphertext, b"hdr", &s.epk, &s.keys, &a).unwrap().unwrap(), b"hello");
        assert_eq!(open(&s.ciphertext, b"hdr", &s.epk, &s.keys, &b).unwrap().unwrap(), b"hello");
        assert!(open(&s.ciphertext, b"hdr", &s.epk, &s.keys, &c).unwrap().is_none());
        assert!(open(&s.ciphertext, b"other", &s.epk, &s.keys, &a).is_err(), "changed AD fails");
        // One to four recipients: four slots, the rest random. Five: eight. Tags differ per envelope for the same key.
        let one = seal(b"x", b"", &targets[..1]).unwrap();
        assert_eq!(one.keys.len(), 4);
        let five: Vec<Seed> = (0..5).map(|_| Seed::generate()).collect();
        assert_eq!(seal(b"x", b"", &identity_targets(&five.iter().map(|s| s.public()).collect::<Vec<_>>()).unwrap()).unwrap().keys.len(), 8);
        let again = seal(b"x", b"", &targets[..1]).unwrap();
        assert!(one.keys.iter().all(|w| again.keys.iter().all(|v| v.tag != w.tag)));
        assert!(one.keys.windows(2).all(|w| w[0].tag <= w[1].tag));
    }

    #[test]
    fn padding_buckets() {
        assert_eq!(pad(b"", BODY_CHUNK).unwrap().len(), 1024);
        assert_eq!(pad(&[1; 1020], BODY_CHUNK).unwrap().len(), 1024);
        assert_eq!(pad(&[1; 1021], BODY_CHUNK).unwrap().len(), 4096);
        assert_eq!(pad(&[1; 70_000], BODY_CHUNK).unwrap().len(), 2 * BODY_CHUNK);
        assert_eq!(pad(&[1; 70_000], BLOB_CHUNK).unwrap().len(), BLOB_CHUNK);
        for n in [0, 5, 1020, 1021, 70_000] {
            let p = pad(&vec![7; n], BODY_CHUNK).unwrap();
            assert!(is_padded_len(p.len(), BODY_CHUNK));
            assert_eq!(unpad(&p).unwrap(), vec![7; n].as_slice());
        }
        let mut p = pad(b"abc", BODY_CHUNK).unwrap();
        p[100] = 1;
        assert!(unpad(&p).is_err(), "nonzero padding refused");
        let (blob, k) = seal_blob(b"tiny").unwrap();
        assert_eq!(blob.len(), blob_len(4));
        assert_eq!(blob.len(), 1024 + 40);
        assert_eq!(open_blob(&blob, &k).unwrap(), b"tiny");
    }
}
