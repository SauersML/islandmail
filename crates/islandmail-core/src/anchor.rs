//! Day anchors: a node's signature over the anti-entropy hash of one closed UTC day (the sorted envelope ids it holds
//! for that day). A day is fixed once a majority of the trust file's nodes signed the same hash for it; mail that turns
//! up for a fixed day outside that set is late. Anchors are signed hybrid (Ed25519 + ML-DSA-65, `sigs`), so what was
//! fixed stays fixed if Ed25519 is ever broken. Rules and reasons: docs/day-anchors.md.

use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};

use crate::keys::{fmt_key, parse_key, PublicKey};
use crate::sigs::{KeyPair, KeySpec};
use crate::{b64u, b64u_decode, parse_ts, ts_from_millis};

pub const DOMAIN: &str = "islandmail/day-anchor/v1";
const DAY_MS: i64 = 86_400_000;
/// A day is anchored no sooner than this after it ends, so mail written just before midnight has reached every node.
pub const SETTLE_MS: i64 = 3_600_000;
/// A node anchors each of the last DAYS days once; an anchor signed later than that after its day is refused, so no
/// node can fill hosts with anchors for days long past.
pub const DAYS: i64 = 7;

/// What a node signs for one day: `node`, `day`, the day `hash` ("n:blake3hex", `DayHasher`) and when (`ts`). The
/// network is bound in the signature only.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Anchor {
    pub v: u32,
    pub node: String,
    pub day: String,
    pub hash: String,
    pub ts: String,
    pub spec: String,
    pub sig: String,
}

/// The anti-entropy hash of a day: BLAKE3 over its sorted ids, each followed by a newline, prefixed by their count.
#[derive(Default)]
pub struct DayHasher {
    h: blake3::Hasher,
    n: u64,
}

impl DayHasher {
    pub fn add(&mut self, id: &str) {
        self.h.update(id.as_bytes());
        self.h.update(b"\n");
        self.n += 1;
    }

    pub fn finish(&self) -> String {
        format!("{}:{}", self.n, self.h.finalize().to_hex())
    }
}

/// When `day` ("YYYY-MM-DD") ends, in ms.
pub fn day_end_ms(day: &str) -> Result<i64> {
    let start = parse_ts(&format!("{day}T00:00:00.000Z")).context("not a day")?;
    Ok(start + DAY_MS)
}

/// The day (UTC) of `ms`.
pub fn day_of(ms: i64) -> String {
    ts_from_millis(ms)[..10].to_string()
}

fn message(network: &str, node: &str, day: &str, hash: &str, ts: &str) -> Vec<u8> {
    crate::paseto::pae(&[DOMAIN.as_bytes(), network.as_bytes(), node.as_bytes(), day.as_bytes(), hash.as_bytes(),
                         ts.as_bytes()])
}

fn is_hash(h: &str) -> bool {
    h.split_once(':').is_some_and(|(n, x)| n.parse::<u64>().is_ok_and(|v| v.to_string() == n) && x.len() == 64
        && x.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
}

impl Anchor {
    /// `key` must be hybrid: an Ed25519-only anchor would not outlive Ed25519.
    pub fn sign(key: &KeyPair, network: &str, day: &str, hash: &str, ts: &str) -> Anchor {
        let node = fmt_key(&key.seed().public());
        let sig = key.sign(DOMAIN.as_bytes(), &message(network, &node, day, hash, ts));
        Anchor { v: 1, node, day: day.into(), hash: hash.into(), ts: ts.into(), spec: key.spec().to_text(), sig: b64u(&sig) }
    }

    pub fn ts_ms(&self) -> i64 {
        parse_ts(&self.ts).unwrap_or(i64::MAX)
    }

    /// The signing node and its key spec, if this is a well-formed hybrid anchor for `network`, signed after its day
    /// settled and not after `now_ms` (plus the envelope clock skew).
    pub fn verify(&self, network: &str, now_ms: i64) -> Result<(PublicKey, KeySpec)> {
        ensure!(self.v == 1, "unknown anchor version {}", self.v);
        let ts = parse_ts(&self.ts).context("bad anchor time")?;
        let end = day_end_ms(&self.day)?;
        ensure!(ts >= end + SETTLE_MS, "anchor signed before its day settled");
        ensure!(ts <= end + DAYS * DAY_MS, "anchor signed more than {DAYS} days after its day");
        ensure!(ts <= now_ms + crate::envelope::FUTURE_SKEW_MS, "anchor dated in the future");
        ensure!(is_hash(&self.hash), "bad anchor hash");
        let node = parse_key(&self.node)?;
        let spec = KeySpec::from_text(&self.spec)?;
        ensure!(spec.is_hybrid() && spec.id() == node, "anchor key is not the node's hybrid key");
        let sig = b64u_decode(&self.sig).context("bad anchor signature")?;
        ensure!(spec.verify(DOMAIN.as_bytes(), &message(network, &self.node, &self.day, &self.hash, &self.ts), &sig),
                "bad anchor signature");
        Ok((node, spec))
    }
}

/// What a host holds of a day's anchors, as (node, hash) pairs: peers send each other a day's anchors only when this
/// differs, so equivocation and earlier signing times reach every host without resending what it has.
pub fn digest(anchors: &[Anchor]) -> String {
    let mut pairs: Vec<String> = anchors.iter().map(|a| format!("{} {}", a.node, a.hash)).collect();
    pairs.sort();
    let mut h = DayHasher::default();
    pairs.iter().for_each(|p| h.add(p));
    h.finish()
}

/// A day's fixed hash and when a majority first held it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fixed {
    pub hash: String,
    pub at_ms: i64,
}

/// The hash a majority of `nodes` signed for one day, if any. A node with two hashes for the day counts for neither.
/// `at_ms` is the latest of the earliest majority's signing times.
pub fn fixed(anchors: &[Anchor], nodes: &[PublicKey]) -> Option<Fixed> {
    let nodes: std::collections::HashSet<String> = nodes.iter().map(fmt_key).collect();
    let mut by_node: std::collections::BTreeMap<&str, Vec<&Anchor>> = Default::default();
    for a in anchors.iter().filter(|a| nodes.contains(&a.node)) {
        by_node.entry(&a.node).or_default().push(a);
    }
    let mut by_hash: std::collections::BTreeMap<&str, Vec<i64>> = Default::default();
    for list in by_node.values() {
        if list.iter().all(|a| a.hash == list[0].hash) {
            by_hash.entry(&list[0].hash).or_default().push(list.iter().map(|a| a.ts_ms()).min().unwrap_or(i64::MAX));
        }
    }
    let need = nodes.len() / 2 + 1;
    by_hash.into_iter().find(|(_, t)| t.len() >= need).map(|(h, mut t)| {
        t.sort_unstable();
        Fixed { hash: h.to_string(), at_ms: t[need - 1] }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::Seed;
    use crate::sigs::SUITE_HYBRID;

    const NET: &str = "net-a";

    fn key() -> KeyPair {
        KeyPair::new(Seed::generate(), SUITE_HYBRID).unwrap()
    }

    fn hash_of(ids: &[&str]) -> String {
        let mut h = DayHasher::default();
        ids.iter().for_each(|i| h.add(i));
        h.finish()
    }

    const DAY: &str = "2026-12-01";

    fn at(h: i64) -> String {
        ts_from_millis(day_end_ms(DAY).unwrap() + h * 3_600_000)
    }

    #[test]
    fn an_anchor_verifies_only_as_signed_on_its_network() {
        let k = key();
        let a = Anchor::sign(&k, NET, DAY, &hash_of(&["x"]), &at(2));
        let now = day_end_ms(DAY).unwrap() + 3 * 3_600_000;
        assert_eq!(a.verify(NET, now).unwrap().0, k.seed().public());
        assert!(a.verify("net-b", now).is_err(), "another network");
        for bad in [Anchor { hash: hash_of(&["x", "y"]), ..a.clone() }, Anchor { day: "2026-11-30".into(), ..a.clone() },
                    Anchor { ts: at(3), ..a.clone() }] {
            assert!(bad.verify(NET, now + DAY_MS).is_err(), "a changed field: {bad:?}");
        }
        let other = key();
        let stolen_spec = Anchor { spec: other.spec().to_text(), ..a.clone() };
        assert!(stolen_spec.verify(NET, now).is_err(), "another node's ML-DSA key");
        let classical = KeyPair::ed25519(k.seed().clone());
        let ed_only = Anchor::sign(&classical, NET, DAY, &hash_of(&["x"]), &at(2));
        assert!(ed_only.verify(NET, now).is_err(), "an Ed25519 signature alone does not anchor");
        // The Ed25519 half of a real anchor, completed with another key's ML-DSA half: what an Ed25519 break gives.
        let mut sig = b64u_decode(&a.sig).unwrap();
        let theirs = b64u_decode(&Anchor::sign(&other, NET, DAY, &a.hash, &a.ts).sig).unwrap();
        sig[64..].copy_from_slice(&theirs[64..]);
        assert!(Anchor { sig: b64u(&sig), ..a.clone() }.verify(NET, now).is_err());
        assert!(Anchor::sign(&k, NET, DAY, &a.hash, &at(0)).verify(NET, now).is_err(), "signed before the day settled");
        assert!(Anchor::sign(&k, NET, DAY, &a.hash, &at(5)).verify(NET, now).is_err(), "dated in the future");
        let late = Anchor::sign(&k, NET, DAY, &a.hash, &at(DAYS * 24 + 1));
        assert!(late.verify(NET, now + DAYS * DAY_MS).is_err(), "signed too long after its day");
    }

    #[test]
    fn a_majority_of_one_hash_fixes_a_day() {
        let keys: Vec<KeyPair> = (0..4).map(|_| key()).collect();
        let nodes: Vec<PublicKey> = keys.iter().map(|k| k.seed().public()).collect();
        let (h, g) = (hash_of(&["a"]), hash_of(&["a", "b"]));
        let sign = |i: usize, hash: &str, hour: i64| Anchor::sign(&keys[i], NET, DAY, hash, &at(hour));
        assert_eq!(fixed(&[sign(0, &h, 2), sign(1, &h, 3)], &nodes), None, "2 of 4 is not a majority");
        let f = fixed(&[sign(0, &h, 2), sign(1, &h, 5), sign(2, &h, 3), sign(3, &g, 1)], &nodes).unwrap();
        assert_eq!(f, Fixed { hash: h.clone(), at_ms: parse_ts(&at(5)).unwrap() }, "the third of three signers fixes it");
        assert_eq!(fixed(&[sign(0, &h, 2), sign(1, &h, 2), sign(1, &g, 2), sign(2, &h, 2)], &nodes), None,
                   "a node that signed two hashes counts for neither");
        let outsider = key();
        let extra = Anchor::sign(&outsider, NET, DAY, &h, &at(2));
        assert_eq!(fixed(&[sign(0, &h, 2), sign(1, &h, 2), extra], &nodes), None, "only the trust file's nodes count");
        assert!(fixed(&[sign(0, &h, 2)], &nodes[..1]).is_some(), "a one-node network fixes its own days");
    }

    #[test]
    fn day_hash_matches_the_sync_format() {
        assert_eq!(hash_of(&[]), format!("0:{}", blake3::hash(b"").to_hex()));
        assert_eq!(hash_of(&["a", "b"]), format!("2:{}", blake3::hash(b"a\nb\n").to_hex()));
        assert!(is_hash(&hash_of(&["a"])) && !is_hash("01:00") && !is_hash(&format!("1:{}", "A".repeat(64))));
    }
}
