//! Key event logs (KEL): identity key rotation with pre-rotation, kills and witnessed recovery (docs/identity-rotation.md).
//!
//! An agent's log starts with an inception event that states its current key and commits to the hash of a rotation
//! key kept elsewhere. A rotation reveals that key, is signed by it, brings in a new current key (which signs too, as
//! proof of possession) and commits to the next rotation key. The current key can only kill itself. Witness nodes
//! named in the log order rotations (receipts) and, after a 72 h wait, can attach a new key when both keys are lost
//! (vouches). `resolve` computes the key state from a set of signed objects: the same set gives the same state in any
//! order.
//!
//! Nothing here does I/O or reads a clock: callers pass `now_ms`.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{anyhow, bail, ensure, Result};

use crate::cert;
use crate::keys::{self, PublicKey, Seed};
use crate::sigs::{KeyPair, KeySpec, ED25519_SIG_LEN, HYBRID_SIG_LEN};
use crate::{b64u, b64u_decode};

pub type Digest = [u8; 32];

pub const VERSION: u8 = 1;
pub const EVENT_MAGIC: &[u8; 5] = b"imkel";
pub const RECEIPT_MAGIC: &[u8; 5] = b"imrct";
pub const KILL_MAGIC: &[u8; 5] = b"imkil";
/// The largest encoded event (a hybrid to hybrid co-signed rotation with 7 witnesses is about 14.5 KB).
pub const MAX_EVENT: usize = 16 * 1024;
pub const MAX_WITNESSES: usize = 7;
/// A recovery takes effect this long after its `ts` at the earliest.
pub const RECOVERY_WAIT_MS: u64 = 72 * 3600 * 1000;
/// How far a recovery's `ts` may be from a vouching witness's clock.
pub const VOUCH_SKEW_MS: u64 = 300_000;

pub const KIND_INCEPTION: u8 = 1;
pub const KIND_ROTATION: u8 = 2;
pub const KIND_RECOVERY: u8 = 3;

/// Signature roles, in the order they are attached.
pub const ROLE_KEY: u8 = 1;
pub const ROLE_REVEAL: u8 = 2;
pub const ROLE_PRIOR: u8 = 3;

pub const RECEIPT: u8 = 1;
pub const VOUCH: u8 = 2;

const SIG_TAG: &[u8] = b"islandmail/kel/v1";
const KILL_TAG: &[u8] = b"islandmail/kel-kill/v1";
const RECEIPT_TAG: &[u8] = b"islandmail/kel-receipt/v1";
const EVENT_CONTEXT: &str = "islandmail/kel/event/v1";
const NEXT_CONTEXT: &str = "islandmail/kel/next/v1";
const AID_TEXT: &str = "kel:";

/// `H("islandmail/kel/next/v1", KeySpec)`: the commitment to a rotation key. The suite byte is inside the hash.
pub fn commitment(next: &KeySpec) -> Digest {
    blake3::derive_key(NEXT_CONTEXT, &next.encode())
}

pub fn fmt_aid(aid: &Digest) -> String {
    format!("{AID_TEXT}{}", b64u(aid))
}

pub fn parse_aid(s: &str) -> Result<Digest> {
    let raw = s.strip_prefix(AID_TEXT).ok_or_else(|| anyhow!("a KEL id starts with kel:"))?;
    let b = b64u_decode(raw).ok_or_else(|| anyhow!("KEL id is not base64url"))?;
    ensure!(b64u(&b) == raw, "KEL id is not canonical base64url");
    b.try_into().map_err(|_| anyhow!("KEL id is not 32 bytes"))
}

/* Witnesses */

/// The receipt threshold for `n` witnesses: a majority (0 when there are none).
pub fn receipt_threshold(n: usize) -> u8 {
    if n == 0 { 0 } else { (n / 2 + 1) as u8 }
}

/// The vouch threshold the client sets for `n` witnesses: max(2, ceil(2n/3)), 0 (recovery off) below 2.
pub fn vouch_threshold(n: usize) -> u8 {
    if n < 2 { 0 } else { (2 * n).div_ceil(3).max(2) as u8 }
}

/// The witness nodes an establishment event names for the next `sn`, with its receipt (`tr`) and vouch (`tv`)
/// thresholds.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Witnesses {
    pub nodes: Vec<PublicKey>,
    pub tr: u8,
    pub tv: u8,
}

impl Witnesses {
    /// Witnesses with the thresholds of the rule (`receipt_threshold`, `vouch_threshold`), sorted and deduplicated.
    pub fn new(mut nodes: Vec<PublicKey>) -> Result<Witnesses> {
        nodes.sort_unstable();
        nodes.dedup();
        let n = nodes.len();
        let w = Witnesses { nodes, tr: receipt_threshold(n), tv: vouch_threshold(n) };
        w.check()?;
        Ok(w)
    }

    /// The verifier's rule: at most 7 node keys, strictly ascending; `n = 0` and `tr = tv = 0`, or `tr` a majority
    /// and `tv` either 0 or in 2..=n with `tr + tv > n` (so a receipted rotation and a vouched recovery for one `sn`
    /// need some witness to sign both).
    pub fn check(&self) -> Result<()> {
        let n = self.nodes.len();
        ensure!(n <= MAX_WITNESSES, "at most {MAX_WITNESSES} witnesses");
        ensure!(self.nodes.windows(2).all(|w| w[0] < w[1]), "witnesses must be strictly ascending");
        for k in &self.nodes {
            keys::x25519_public(k)?;
        }
        let (tr, tv) = (usize::from(self.tr), usize::from(self.tv));
        if n == 0 {
            ensure!(tr == 0 && tv == 0, "no witnesses: both thresholds must be 0");
        } else {
            ensure!(tr == n / 2 + 1, "the receipt threshold must be a majority of the witnesses");
            ensure!(tv == 0 || ((2..=n).contains(&tv) && tr + tv > n),
                    "the vouch threshold must be 0, or from 2 to the witness count with receipts + vouches above it");
        }
        Ok(())
    }

    fn encode(&self, out: &mut Vec<u8>) {
        out.push(self.nodes.len() as u8);
        for k in &self.nodes {
            out.extend_from_slice(k);
        }
        out.push(self.tr);
        out.push(self.tv);
    }

    fn decode(r: &mut Reader) -> Result<Witnesses> {
        let n = usize::from(r.u8()?);
        ensure!(n <= MAX_WITNESSES, "at most {MAX_WITNESSES} witnesses");
        let nodes = (0..n).map(|_| r.array::<32>()).collect::<Result<Vec<_>>>()?;
        let w = Witnesses { nodes, tr: r.u8()?, tv: r.u8()? };
        w.check()?;
        Ok(w)
    }

    pub fn contains(&self, node: &PublicKey) -> bool {
        self.nodes.binary_search(node).is_ok()
    }
}

/* Byte reading */

struct Reader<'a> {
    b: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn new(b: &'a [u8]) -> Self {
        Reader { b, at: 0 }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.at.checked_add(n).filter(|&e| e <= self.b.len()).ok_or_else(|| anyhow!("truncated"))?;
        let out = &self.b[self.at..end];
        self.at = end;
        Ok(out)
    }

    fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(self.array()?))
    }

    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(self.array()?))
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        Ok(self.take(N)?.try_into().expect("N bytes"))
    }

    fn str(&mut self) -> Result<String> {
        let n = usize::from(self.u8()?);
        String::from_utf8(self.take(n)?.to_vec()).map_err(|_| anyhow!("not UTF-8"))
    }

    fn key(&mut self) -> Result<KeySpec> {
        let (k, n) = KeySpec::decode_prefix(&self.b[self.at..])?;
        self.at += n;
        Ok(k)
    }

    fn rest(&self) -> usize {
        self.b.len() - self.at
    }

    fn done(&self) -> Result<()> {
        ensure!(self.at == self.b.len(), "trailing bytes");
        Ok(())
    }
}

fn put_str(out: &mut Vec<u8>, s: &str) {
    out.push(s.len() as u8);
    out.extend_from_slice(s.as_bytes());
}

/// A signature's length must match the suite of the key that makes it; a P signature (the last one, by a key the event
/// does not carry) may be either length.
fn sig_of(r: &mut Reader, len: Option<usize>) -> Result<Vec<u8>> {
    let len = match len {
        Some(l) => l,
        None => {
            let rest = r.rest();
            ensure!(rest == ED25519_SIG_LEN || rest == HYBRID_SIG_LEN, "a co-signature has the length of neither suite");
            rest
        }
    };
    Ok(r.take(len)?.to_vec())
}

/* Events */

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Payload {
    Inception { name: String, sub: String, key: KeySpec, next: Digest, witnesses: Witnesses },
    /// `cosigned`: flags bit 0, the outgoing current key signs too (role P).
    Rotation { reveal: KeySpec, key: KeySpec, next: Digest, witnesses: Witnesses, cosigned: bool },
    /// `eff`: when the recovery takes effect (unix ms), at least 72 h after `ts`.
    Recovery { key: KeySpec, next: Digest, witnesses: Witnesses, eff: u64 },
}

/// An establishment event with its attached signatures (role, signature), roles strictly ascending.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Event {
    /// The network the log belongs to (the trust file's `network`, 32 bytes): every event of a log carries its
    /// inception's, so a log never spans networks and two networks never share an `aid`.
    pub net: Digest,
    /// The log id; for inception, its own digest (the body carries 32 zero bytes there).
    pub aid: Digest,
    pub sn: u32,
    pub prev: Digest,
    pub ts: u64,
    pub payload: Payload,
    pub sigs: Vec<(u8, Vec<u8>)>,
}

impl Event {
    pub fn kind(&self) -> u8 {
        match self.payload {
            Payload::Inception { .. } => KIND_INCEPTION,
            Payload::Rotation { .. } => KIND_ROTATION,
            Payload::Recovery { .. } => KIND_RECOVERY,
        }
    }

    /// The new current key this event sets.
    pub fn key(&self) -> &KeySpec {
        match &self.payload {
            Payload::Inception { key, .. } | Payload::Rotation { key, .. } | Payload::Recovery { key, .. } => key,
        }
    }

    pub fn next(&self) -> &Digest {
        match &self.payload {
            Payload::Inception { next, .. } | Payload::Rotation { next, .. } | Payload::Recovery { next, .. } => next,
        }
    }

    pub fn witnesses(&self) -> &Witnesses {
        match &self.payload {
            Payload::Inception { witnesses, .. } | Payload::Rotation { witnesses, .. }
            | Payload::Recovery { witnesses, .. } => witnesses,
        }
    }

    pub fn body(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(512);
        out.extend_from_slice(EVENT_MAGIC);
        out.push(VERSION);
        out.push(self.kind());
        out.extend_from_slice(&self.net);
        let aid = if self.kind() == KIND_INCEPTION { [0; 32] } else { self.aid };
        out.extend_from_slice(&aid);
        out.extend_from_slice(&self.sn.to_be_bytes());
        out.extend_from_slice(&self.prev);
        out.extend_from_slice(&self.ts.to_be_bytes());
        match &self.payload {
            Payload::Inception { name, sub, key, next, witnesses } => {
                put_str(&mut out, name);
                put_str(&mut out, sub);
                out.extend(key.encode());
                out.extend_from_slice(next);
                witnesses.encode(&mut out);
            }
            Payload::Rotation { reveal, key, next, witnesses, cosigned } => {
                out.extend(reveal.encode());
                out.extend(key.encode());
                out.extend_from_slice(next);
                witnesses.encode(&mut out);
                out.push(u8::from(*cosigned));
            }
            Payload::Recovery { key, next, witnesses, eff } => {
                out.extend(key.encode());
                out.extend_from_slice(next);
                witnesses.encode(&mut out);
                out.extend_from_slice(&eff.to_be_bytes());
            }
        }
        out
    }

    /// `H("islandmail/kel/event/v1", body)`. Signatures are not part of it.
    pub fn digest(&self) -> Digest {
        blake3::derive_key(EVENT_CONTEXT, &self.body())
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.body();
        out.push(self.sigs.len() as u8);
        for (role, sig) in &self.sigs {
            out.push(*role);
            out.extend_from_slice(sig);
        }
        out
    }

    /// Parses an event: shape, canonical keys, the witness rule and signature lengths. Signatures are checked by
    /// `check_signatures` (and against the log by `resolve`).
    pub fn decode(b: &[u8]) -> Result<Event> {
        ensure!(b.len() <= MAX_EVENT, "event over {MAX_EVENT} bytes");
        let mut r = Reader::new(b);
        ensure!(r.take(5)? == EVENT_MAGIC, "not a key event");
        ensure!(r.u8()? == VERSION, "unknown key event version");
        let kind = r.u8()?;
        let net = r.array::<32>()?;
        let aid = r.array::<32>()?;
        let (sn, prev, ts) = (r.u32()?, r.array::<32>()?, r.u64()?);
        let payload = match kind {
            KIND_INCEPTION => {
                ensure!(aid == [0; 32] && sn == 0 && prev == [0; 32], "inception has sn 0 and zero aid and prev");
                let (name, sub) = (r.str()?, r.str()?);
                ensure!(cert::valid_name(&name), "invalid agent name");
                ensure!(cert::valid_sub(&sub), "invalid agent subject");
                Payload::Inception { name, sub, key: r.key()?, next: r.array()?, witnesses: Witnesses::decode(&mut r)? }
            }
            KIND_ROTATION => {
                let (reveal, key, next, witnesses) = (r.key()?, r.key()?, r.array()?, Witnesses::decode(&mut r)?);
                let flags = r.u8()?;
                ensure!(flags <= 1, "unknown rotation flags");
                Payload::Rotation { reveal, key, next, witnesses, cosigned: flags == 1 }
            }
            KIND_RECOVERY => {
                Payload::Recovery { key: r.key()?, next: r.array()?, witnesses: Witnesses::decode(&mut r)?, eff: r.u64()? }
            }
            k => bail!("unknown key event kind {k}"),
        };
        ensure!(kind == KIND_INCEPTION || sn > 0, "only inception has sn 0");
        let mut e = Event { net, aid, sn, prev, ts, payload, sigs: Vec::new() };
        if kind == KIND_INCEPTION {
            e.aid = e.digest();
        }
        let count = r.u8()?;
        let mut last = 0u8;
        for _ in 0..count {
            let role = r.u8()?;
            ensure!(role > last, "signature roles must be strictly ascending");
            last = role;
            let len = match (role, &e.payload) {
                (ROLE_KEY, _) => Some(e.key().sig_len()),
                (ROLE_REVEAL, Payload::Rotation { reveal, .. }) => Some(reveal.sig_len()),
                (ROLE_PRIOR, Payload::Rotation { cosigned: true, .. }) => None,
                (ROLE_PRIOR, Payload::Rotation { .. }) => bail!("a co-signature on a rotation not flagged co-signed"),
                _ => bail!("signature role {role} does not belong on this event"),
            };
            let sig = sig_of(&mut r, len)?;
            e.sigs.push((role, sig));
        }
        r.done()?;
        Ok(e)
    }

    pub fn sig(&self, role: u8) -> Option<&[u8]> {
        self.sigs.iter().find(|(r, _)| *r == role).map(|(_, s)| s.as_slice())
    }

    /// Adds (or replaces) the signature of `role` by `key`, keeping roles ascending.
    pub fn sign(&mut self, role: u8, key: &KeyPair) {
        let sig = key.sign(SIG_TAG, &self.body());
        self.put_sig(role, sig);
    }

    /// As `sign`, with fixed ML-DSA randomness (test vectors only).
    pub fn sign_with_rnd(&mut self, role: u8, key: &KeyPair, rnd: &[u8; 32]) {
        let sig = key.sign_with_rnd(SIG_TAG, &self.body(), rnd);
        self.put_sig(role, sig);
    }

    fn put_sig(&mut self, role: u8, sig: Vec<u8>) {
        self.sigs.retain(|(r, _)| *r != role);
        self.sigs.push((role, sig));
        self.sigs.sort_by_key(|(r, _)| *r);
    }

    fn verifies(&self, role: u8, key: &KeySpec) -> bool {
        self.sig(role).is_some_and(|s| key.verify(SIG_TAG, &self.body(), s))
    }

    /// The signatures that need no log state: K always; R for a rotation. (P needs the outgoing key: `resolve`.)
    pub fn check_signatures(&self) -> Result<()> {
        ensure!(self.verifies(ROLE_KEY, self.key()), "the new key's signature (proof of possession) is missing or invalid");
        if let Payload::Rotation { reveal, .. } = &self.payload {
            ensure!(self.verifies(ROLE_REVEAL, reveal), "the rotation key's signature is missing or invalid");
        }
        Ok(())
    }

    /// An inception event: `aid` is its digest.
    pub fn inception(net: Digest, name: &str, sub: &str, key: &KeySpec, next: Digest, witnesses: Witnesses, ts: u64)
                     -> Result<Event> {
        ensure!(cert::valid_name(name), "invalid agent name");
        ensure!(cert::valid_sub(sub), "invalid agent subject");
        witnesses.check()?;
        let mut e = Event { net, aid: [0; 32], sn: 0, prev: [0; 32], ts,
                            payload: Payload::Inception { name: name.into(), sub: sub.into(), key: key.clone(), next, witnesses },
                            sigs: vec![] };
        e.aid = e.digest();
        Ok(e)
    }

    /// An unsigned rotation following `state`.
    pub fn rotation(state: &State, reveal: &KeySpec, key: &KeySpec, next: Digest, witnesses: Witnesses, cosigned: bool,
                    ts: u64) -> Result<Event> {
        witnesses.check()?;
        Ok(Event { net: state.net, aid: state.aid, sn: state.sn + 1, prev: state.digest, ts,
                   payload: Payload::Rotation { reveal: reveal.clone(), key: key.clone(), next, witnesses, cosigned },
                   sigs: vec![] })
    }

    /// An unsigned recovery following `state`, effective `RECOVERY_WAIT_MS` after `ts`.
    pub fn recovery(state: &State, key: &KeySpec, next: Digest, witnesses: Witnesses, ts: u64) -> Result<Event> {
        witnesses.check()?;
        Ok(Event { net: state.net, aid: state.aid, sn: state.sn + 1, prev: state.digest, ts,
                   payload: Payload::Recovery { key: key.clone(), next, witnesses, eff: ts + RECOVERY_WAIT_MS },
                   sigs: vec![] })
    }
}

/* Receipts and vouches */

/// A witness node's receipt (kind 1) of an event, or its vouch (kind 2) for a recovery.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Receipt {
    pub kind: u8,
    pub aid: Digest,
    pub sn: u32,
    pub digest: Digest,
    pub witness: PublicKey,
    pub ts: u64,
    pub sig: [u8; 64],
}

impl Receipt {
    fn signed_part(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(115);
        out.extend_from_slice(RECEIPT_MAGIC);
        out.push(VERSION);
        out.push(self.kind);
        out.extend_from_slice(&self.aid);
        out.extend_from_slice(&self.sn.to_be_bytes());
        out.extend_from_slice(&self.digest);
        out.extend_from_slice(&self.witness);
        out.extend_from_slice(&self.ts.to_be_bytes());
        out
    }

    fn message(&self) -> Vec<u8> {
        [RECEIPT_TAG, b"\n", &self.signed_part()].concat()
    }

    pub fn sign(node: &Seed, kind: u8, event: &Event, ts: u64) -> Receipt {
        let mut r = Receipt { kind, aid: event.aid, sn: event.sn, digest: event.digest(), witness: node.public(), ts,
                              sig: [0; 64] };
        r.sig = node.sign(&r.message());
        r
    }

    pub fn encode(&self) -> Vec<u8> {
        [self.signed_part(), self.sig.to_vec()].concat()
    }

    /// Parses and checks the witness's signature (not whether the witness is one the log names: `resolve`).
    pub fn decode(b: &[u8]) -> Result<Receipt> {
        let mut r = Reader::new(b);
        ensure!(r.take(5)? == RECEIPT_MAGIC, "not a receipt");
        ensure!(r.u8()? == VERSION, "unknown receipt version");
        let kind = r.u8()?;
        ensure!(kind == RECEIPT || kind == VOUCH, "unknown receipt kind");
        let out = Receipt { kind, aid: r.array()?, sn: r.u32()?, digest: r.array()?, witness: r.array()?, ts: r.u64()?,
                            sig: r.array()? };
        r.done()?;
        keys::x25519_public(&out.witness)?;
        ensure!(keys::verify(&out.witness, &out.message(), &out.sig), "receipt signature does not verify");
        Ok(out)
    }
}

/* Kills */

/// The current key of event (sn, digest) disowning itself from `cutoff` on.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Kill {
    pub aid: Digest,
    pub sn: u32,
    pub digest: Digest,
    pub ts: u64,
    pub cutoff: u64,
    pub sig: Vec<u8>,
}

impl Kill {
    fn signed_part(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(90);
        out.extend_from_slice(KILL_MAGIC);
        out.push(VERSION);
        out.extend_from_slice(&self.aid);
        out.extend_from_slice(&self.sn.to_be_bytes());
        out.extend_from_slice(&self.digest);
        out.extend_from_slice(&self.ts.to_be_bytes());
        out.extend_from_slice(&self.cutoff.to_be_bytes());
        out
    }

    pub fn sign(key: &KeyPair, event: &Event, ts: u64, cutoff: u64) -> Result<Kill> {
        ensure!(cutoff <= ts, "the cutoff is after the kill");
        ensure!(key.spec() == *event.key(), "only the key the event set can kill it");
        let mut k = Kill { aid: event.aid, sn: event.sn, digest: event.digest(), ts, cutoff, sig: vec![] };
        k.sig = key.sign(KILL_TAG, &k.signed_part());
        Ok(k)
    }

    pub fn sign_with_rnd(key: &KeyPair, event: &Event, ts: u64, cutoff: u64, rnd: &[u8; 32]) -> Result<Kill> {
        let mut k = Self::sign(key, event, ts, cutoff)?;
        k.sig = key.sign_with_rnd(KILL_TAG, &k.signed_part(), rnd);
        Ok(k)
    }

    pub fn encode(&self) -> Vec<u8> {
        [self.signed_part(), self.sig.clone()].concat()
    }

    /// Parses a kill. Its signature is checked against the event it names (`verify`, `resolve`).
    pub fn decode(b: &[u8]) -> Result<Kill> {
        let mut r = Reader::new(b);
        ensure!(r.take(5)? == KILL_MAGIC, "not a kill");
        ensure!(r.u8()? == VERSION, "unknown kill version");
        let (aid, sn, digest, ts, cutoff) = (r.array()?, r.u32()?, r.array()?, r.u64()?, r.u64()?);
        ensure!(cutoff <= ts, "the cutoff is after the kill");
        let sig = sig_of(&mut r, None)?;
        r.done()?;
        Ok(Kill { aid, sn, digest, ts, cutoff, sig })
    }

    pub fn verify(&self, key: &KeySpec) -> bool {
        key.verify(KILL_TAG, &self.signed_part(), &self.sig)
    }
}

/// Any KEL object, by its magic.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Object {
    Event(Event),
    Receipt(Receipt),
    Kill(Kill),
}

impl Object {
    pub fn decode(b: &[u8]) -> Result<Object> {
        match b.get(..5) {
            Some(m) if m == EVENT_MAGIC => Ok(Object::Event(Event::decode(b)?)),
            Some(m) if m == RECEIPT_MAGIC => Ok(Object::Receipt(Receipt::decode(b)?)),
            Some(m) if m == KILL_MAGIC => Ok(Object::Kill(Kill::decode(b)?)),
            _ => bail!("not a KEL object"),
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        match self {
            Object::Event(e) => e.encode(),
            Object::Receipt(r) => r.encode(),
            Object::Kill(k) => k.encode(),
        }
    }

    pub fn aid(&self) -> Digest {
        match self {
            Object::Event(e) => e.aid,
            Object::Receipt(r) => r.aid,
            Object::Kill(k) => k.aid,
        }
    }
}

/* Key state */

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Live,
    /// The rotation key signed two rotations from one state and no recovery settled it: no key signs.
    Frozen,
    /// Two recoveries were vouched at one `sn` (witness equivocation): the identity cannot continue.
    Dead,
}

/// How a key stopped being current.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ended {
    /// A rotation the outgoing key co-signed: its mail dated before the rotation stays good for the relay window.
    CosignedRotation,
    Rotation,
    Recovery,
}

/// One key's time as the current key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Era {
    pub sn: u32,
    pub digest: Digest,
    pub key: KeySpec,
    pub from_ms: u64,
    /// The `ts` of the event that replaced it, and how.
    pub until: Option<(u64, Ended)>,
    /// The lowest kill cutoff for this key.
    pub killed: Option<u64>,
}

/// What signatures by a key at a time count as, under a log's state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyUse {
    /// The current key, not killed at that time.
    Current,
    /// An earlier key, signing before it was replaced and before any kill cutoff.
    Earlier(Ended),
    No,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct State {
    /// The network of the log (its inception's `net`).
    pub net: Digest,
    pub aid: Digest,
    pub name: String,
    pub sub: String,
    pub sn: u32,
    pub digest: Digest,
    pub key: KeySpec,
    pub next: Digest,
    pub witnesses: Witnesses,
    pub status: Status,
    /// Every key the log has set, oldest first; the last is the current one.
    pub eras: Vec<Era>,
    /// A vouched recovery at `sn + 1` that is not effective yet: when it takes effect.
    pub pending_recovery: Option<u64>,
}

impl State {
    pub fn inception_key(&self) -> &KeySpec {
        &self.eras[0].key
    }

    /// The key that signs for the identity now: None when frozen, dead, or the current key was killed.
    pub fn signing_key(&self) -> Option<&KeySpec> {
        (self.status == Status::Live && self.eras.last().is_some_and(|e| e.killed.is_none())).then_some(&self.key)
    }

    pub fn era(&self, key: &PublicKey) -> Option<&Era> {
        self.eras.iter().find(|e| e.key.id() == *key)
    }

    /// How a signature by `key` dated `at_ms` counts: the current key (live, before any kill cutoff), or an earlier
    /// one dated before it was replaced and before its kill cutoff. The caller applies the rest of the policy for
    /// earlier keys (the relay window for co-signed rotations, and "seen before the rotation" otherwise).
    pub fn key_use(&self, key: &PublicKey, at_ms: u64) -> KeyUse {
        let Some(era) = self.era(key) else { return KeyUse::No };
        // A key the log brought in later does not sign for times before it (the inception key existed before its log).
        let before = era.sn > 0 && at_ms < era.from_ms.saturating_sub(cert::CERTIFY_SKEW_MS as u64);
        if before || era.killed.is_some_and(|c| at_ms >= c) {
            return KeyUse::No;
        }
        match era.until {
            None if self.status == Status::Live => KeyUse::Current,
            None => KeyUse::No,
            Some((t, how)) if at_ms < t => KeyUse::Earlier(how),
            Some(_) => KeyUse::No,
        }
    }

    fn after(&self, e: &Event) -> State {
        let mut eras = self.eras.clone();
        let ended = match &e.payload {
            Payload::Rotation { cosigned: true, .. } => Ended::CosignedRotation,
            Payload::Rotation { .. } => Ended::Rotation,
            _ => Ended::Recovery,
        };
        if let Some(last) = eras.last_mut() {
            last.until = Some((e.ts, ended));
        }
        eras.push(Era { sn: e.sn, digest: e.digest(), key: e.key().clone(), from_ms: e.ts, until: None, killed: None });
        State { net: self.net, aid: self.aid, name: self.name.clone(), sub: self.sub.clone(), sn: e.sn, digest: e.digest(),
                key: e.key().clone(), next: *e.next(), witnesses: e.witnesses().clone(), status: Status::Live, eras,
                pending_recovery: None }
    }
}

/// The objects of one log. An event body can arrive with different signatures (hedged hybrid signatures differ, a
/// rotation gains its R signature on another host): a copy keeps only signatures that verify (P once the event it
/// follows is here), and is kept when it adds one. A role's signature counts if any copy carries it, so the answer
/// does not depend on arrival order, and nobody without a key can add or push out a signature.
#[derive(Clone, Debug, Default)]
pub struct Log {
    pub events: BTreeMap<Digest, Vec<Event>>,
    pub receipts: BTreeSet<Receipt>,
    pub kills: BTreeSet<Kill>,
}

/// The signatures of `e` that verify: K, R (a rotation's) and P (a co-signed rotation's, by `prior`, the key of the
/// event it follows; kept unchecked while that is not known).
fn valid_sigs(e: &Event, prior: Option<&KeySpec>) -> Vec<(u8, Vec<u8>)> {
    let m = e.body();
    e.sigs.iter().filter(|(role, sig)| match (*role, &e.payload) {
        (ROLE_KEY, _) => e.key().verify(SIG_TAG, &m, sig),
        (ROLE_REVEAL, Payload::Rotation { reveal, .. }) => reveal.verify(SIG_TAG, &m, sig),
        (ROLE_PRIOR, Payload::Rotation { cosigned: true, .. }) => prior.is_none_or(|k| k.verify(SIG_TAG, &m, sig)),
        _ => false,
    }).cloned().collect()
}

impl Log {
    /// Adds an object; true when it was new here.
    pub fn add(&mut self, o: Object) -> bool {
        match o {
            Object::Event(mut e) => {
                let prior = self.events.get(&e.prev).map(|c| c[0].key().clone());
                e.sigs = valid_sigs(&e, prior.as_ref());
                let d = e.digest();
                let key = e.key().clone();
                if e.sigs.is_empty() || self.events.get(&d).is_some_and(|c| c.iter().any(|c| e.sigs.iter().all(|s| c.sigs.contains(s)))) {
                    return false;
                }
                let copies = self.events.entry(d).or_default();
                copies.retain(|k| !k.sigs.iter().all(|s| e.sigs.contains(s)));
                copies.push(e);
                // Its followers' P signatures can be checked now.
                for copies in self.events.values_mut().filter(|c| c[0].prev == d) {
                    let checked: Vec<Event> = copies.drain(..).map(|mut c| { c.sigs = valid_sigs(&c, Some(&key)); c }).collect();
                    for c in checked {
                        if !c.sigs.is_empty() && !copies.iter().any(|k: &Event| c.sigs.iter().all(|s| k.sigs.contains(s))) {
                            copies.retain(|k| !k.sigs.iter().all(|s| c.sigs.contains(s)));
                            copies.push(c);
                        }
                    }
                }
                self.events.retain(|_, c| !c.is_empty());
                true
            }
            Object::Receipt(r) => self.receipts.insert(r),
            Object::Kill(k) => self.kills.insert(k),
        }
    }

    pub fn from_objects(objects: impl IntoIterator<Item = Object>) -> Log {
        let mut l = Log::default();
        for o in objects {
            l.add(o);
        }
        l
    }

    /// Every object, events first (each copy), then receipts, then kills.
    pub fn objects(&self) -> Vec<Object> {
        let mut out: Vec<Object> = self.events.values().flatten().cloned().map(Object::Event).collect();
        out.extend(self.receipts.iter().cloned().map(Object::Receipt));
        out.extend(self.kills.iter().cloned().map(Object::Kill));
        out
    }

    fn signed(&self, d: &Digest, role: u8, key: &KeySpec) -> bool {
        self.events.get(d).is_some_and(|copies| copies.iter().any(|e| e.verifies(role, key)))
    }

    /// Distinct members of `w` that signed a `kind` receipt for `(sn, digest)`, with the earliest `ts` each.
    fn signers(&self, kind: u8, aid: &Digest, sn: u32, digest: &Digest, w: &Witnesses) -> BTreeMap<PublicKey, u64> {
        let mut out = BTreeMap::new();
        for r in &self.receipts {
            if r.kind == kind && r.aid == *aid && r.sn == sn && r.digest == *digest && w.contains(&r.witness) {
                let t = out.entry(r.witness).or_insert(r.ts);
                *t = (*t).min(r.ts);
            }
        }
        out
    }

    fn receipted(&self, s: &State, e: &Event) -> bool {
        self.signers(RECEIPT, &s.aid, e.sn, &e.digest(), &s.witnesses).len() >= usize::from(s.witnesses.tr)
    }

    fn vouched(&self, s: &State, e: &Event) -> bool {
        s.witnesses.tv > 0 && self.signers(VOUCH, &s.aid, e.sn, &e.digest(), &s.witnesses).len() >= usize::from(s.witnesses.tv)
    }

    /// Events at `sn + 1` after `s`: (rotations with a valid R signature by the committed key, whatever else is wrong
    /// with them; fully valid rotations; valid recoveries).
    fn candidates(&self, s: &State) -> (Vec<&Event>, Vec<&Event>, Vec<&Event>) {
        let (mut revealed, mut rots, mut recs) = (vec![], vec![], vec![]);
        let used: BTreeSet<PublicKey> = s.eras.iter().map(|e| e.key.id()).collect();
        for (d, copies) in &self.events {
            let e = &copies[0];
            if e.aid != s.aid || e.net != s.net || e.sn != s.sn + 1 || e.prev != s.digest {
                continue;
            }
            // Suites never go down, and a key the log has used never comes back.
            let fresh_key = e.key().suite() >= s.key.suite() && !used.contains(&e.key().id())
                && self.signed(d, ROLE_KEY, e.key());
            match &e.payload {
                Payload::Rotation { reveal, key, cosigned, .. } => {
                    if commitment(reveal) != s.next || !self.signed(d, ROLE_REVEAL, reveal) {
                        continue;
                    }
                    revealed.push(e);
                    let prior_ok = !*cosigned || self.signed(d, ROLE_PRIOR, &s.key);
                    if fresh_key && prior_ok && key.id() != reveal.id() {
                        rots.push(e);
                    }
                }
                Payload::Recovery { eff, .. } => {
                    if fresh_key && s.witnesses.tv > 0 && *eff >= e.ts.saturating_add(RECOVERY_WAIT_MS) {
                        recs.push(e);
                    }
                }
                Payload::Inception { .. } => {}
            }
        }
        (revealed, rots, recs)
    }

    /// A log frozen by a fork at `s.sn + 1` (rule 3.i) moves on when exactly one of the forked rotations is receipted
    /// and a receipted rotation follows it: the state after that one rotation, where witnesses receipt what follows.
    pub fn past_fork(&self, s: &State) -> Option<State> {
        match self.candidates(s).1.into_iter().filter(|e| self.receipted(s, e)).collect::<Vec<_>>().as_slice() {
            [one] => Some(s.after(one)),
            _ => None,
        }
    }

    /// The valid rotations at `s.sn + 1` (what a witness may receipt), whatever their receipts.
    pub fn rotations_after(&self, s: &State) -> Vec<&Event> {
        self.candidates(s).1
    }

    /// The rotations at `s.sn + 1` that reveal the committed key with its signature (two prove the rotation key was
    /// used twice: rule 3.i).
    pub fn revealed_after(&self, s: &State) -> Vec<&Event> {
        self.candidates(s).0
    }

    /// The valid recoveries at `s.sn + 1` (what an operator may vouch for), whatever their vouches.
    pub fn recoveries_after(&self, s: &State) -> Vec<&Event> {
        self.candidates(s).2
    }

    /// Whether `e` (any copy) carries a valid signature for `role` by `key`.
    pub fn has_signature(&self, e: &Event, role: u8, key: &KeySpec) -> bool {
        self.signed(&e.digest(), role, key)
    }

    /// The key state of log `aid` at `now_ms`. Err when the set holds no valid inception for `aid`.
    pub fn resolve(&self, aid: &Digest, now_ms: u64) -> Result<State> {
        let icp = self.events.get(aid).map(|c| &c[0]).filter(|e| e.kind() == KIND_INCEPTION && e.aid == *aid)
            .ok_or_else(|| anyhow!("no inception event for {}", fmt_aid(aid)))?;
        ensure!(self.signed(aid, ROLE_KEY, icp.key()), "the inception key's signature is missing or invalid");
        let Payload::Inception { name, sub, .. } = &icp.payload else { unreachable!() };
        let mut s = State { net: icp.net, aid: *aid, name: name.clone(), sub: sub.clone(), sn: 0, digest: *aid, key: icp.key().clone(),
                            next: *icp.next(), witnesses: icp.witnesses().clone(), status: Status::Live,
                            eras: vec![Era { sn: 0, digest: *aid, key: icp.key().clone(), from_ms: icp.ts, until: None,
                                             killed: None }],
                            pending_recovery: None };
        loop {
            let (revealed, rots, recs) = self.candidates(&s);
            let vouched: Vec<&Event> = recs.iter().copied().filter(|e| self.vouched(&s, e)).collect();
            let effective = |e: &&Event| matches!(e.payload, Payload::Recovery { eff, .. } if now_ms >= eff);
            let pending = |v: &[&Event]| v.iter().filter_map(|e| match e.payload {
                Payload::Recovery { eff, .. } if now_ms < eff => Some(eff),
                _ => None,
            }).min();
            let chosen: Option<&Event> = if revealed.len() >= 2 {
                // 3.i Rotation-key duplicity. The log moved on only if exactly one rotation is receipted and a
                // receipted rotation follows it.
                let receipted: Vec<&Event> = rots.iter().copied().filter(|e| self.receipted(&s, e)).collect();
                let moved_on = match receipted.as_slice() {
                    [one] => {
                        let after = s.after(one);
                        let (_, next_rots, _) = self.candidates(&after);
                        next_rots.iter().any(|e| self.receipted(&after, e))
                    }
                    _ => false,
                };
                if moved_on {
                    Some(receipted[0])
                } else if vouched.len() >= 2 {
                    s.status = Status::Dead;
                    None
                } else {
                    match vouched.iter().copied().filter(effective).collect::<Vec<_>>().as_slice() {
                        [one] => Some(*one),
                        _ => {
                            s.status = Status::Frozen;
                            s.pending_recovery = pending(&vouched);
                            None
                        }
                    }
                }
            } else if vouched.len() >= 2 {
                // 3.ii Witness equivocation.
                s.status = Status::Dead;
                None
            } else {
                let rot = rots.first().copied().filter(|e| self.receipted(&s, e));
                let rec = vouched.first().copied();
                match (rot, rec) {
                    (Some(r), Some(v)) => {
                        // 3.iii The rotation wins iff `tr` of its receipts predate the recovery's effect.
                        let Payload::Recovery { eff, .. } = v.payload else { unreachable!() };
                        let early = self.signers(RECEIPT, &s.aid, r.sn, &r.digest(), &s.witnesses).values()
                            .filter(|&&t| t < eff).count();
                        if early >= usize::from(s.witnesses.tr) {
                            Some(r)
                        } else if effective(&v) {
                            Some(v)
                        } else {
                            s.pending_recovery = Some(eff);
                            None
                        }
                    }
                    (Some(r), None) => Some(r),
                    (None, Some(v)) if effective(&v) => Some(v),
                    (None, Some(v)) => {
                        s.pending_recovery = pending(&[v]);
                        None
                    }
                    (None, None) => None,
                }
            };
            match chosen {
                Some(e) => s = s.after(e),
                None => break,
            }
        }
        // Kills: a grow-only set, each against the key of the event it names.
        for k in &self.kills {
            if k.aid != *aid {
                continue;
            }
            if let Some(era) = s.eras.iter_mut().find(|e| e.sn == k.sn && e.digest == k.digest) {
                if k.cutoff <= k.ts && k.verify(&era.key) {
                    era.killed = Some(era.killed.map_or(k.cutoff, |c| c.min(k.cutoff)));
                }
            }
        }
        Ok(s)
    }
}

#[cfg(test)]
mod tests;
