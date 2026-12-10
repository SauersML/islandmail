//! A node identity signs a fresh encryption key for one network and one six-hour UTC interval: the X25519 key alone
//! (`NodeEncryptionKey`, envelope v1) and, from the same random epoch seed, the X25519 + ML-KEM-1024 pair
//! (`NodeHybridKey`, envelope v2). The two travel as separate records so nodes that know only the first still parse
//! what they are sent.

use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use x25519_dalek::{PublicKey as XPublic, StaticSecret};

use crate::keys::{self, fmt_key, PublicKey, Seed};
use crate::{b64u, b64u_decode};

pub const ROTATION_MS: i64 = 6 * 60 * 60 * 1000;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeEncryptionKey {
    pub node: String,
    pub network: String,
    pub epoch: i64,
    pub x25519: String,
    pub sig: String,
}

impl NodeEncryptionKey {
    pub fn issue(identity: &Seed, network: &str, epoch: i64, encryption_seed: &Seed) -> Self {
        let public = XPublic::from(&encryption_seed.x25519_secret());
        let mut record = Self {
            node: fmt_key(&identity.public()), network: network.into(), epoch, x25519: b64u(public.as_bytes()), sig: String::new(),
        };
        record.sig = b64u(&identity.sign(&record.statement()));
        record
    }

    fn statement(&self) -> Vec<u8> {
        crate::signed("islandmail/node-x25519/v1", &self.network, &[self.node.as_bytes(), &self.epoch.to_le_bytes(),
                      self.x25519.as_bytes()])
    }

    pub fn verify(&self, pinned: &PublicKey, network: &str, now: i64) -> Result<[u8; 32]> {
        ensure!(self.node == fmt_key(pinned) && self.network == network, "wrong node or network for encryption key");
        ensure!(self.epoch >= 0 && self.epoch == now.div_euclid(ROTATION_MS), "encryption key outside its sending interval");
        let raw: [u8; 32] = b64u_decode(&self.x25519).and_then(|b| b.try_into().ok()).context("invalid X25519 key")?;
        ensure!(b64u(&raw) == self.x25519, "noncanonical encryption key encoding");
        let sig = b64u_decode(&self.sig).context("invalid encryption key signature")?;
        ensure!(keys::verify(pinned, &self.statement(), &sig), "invalid encryption key signature");
        ensure!(StaticSecret::from([0x42; 32]).diffie_hellman(&XPublic::from(raw)).was_contributory(), "low-order encryption key");
        Ok(raw)
    }
}

/// A node's hybrid encryption key for one interval: the epoch seed's X25519 key and its ML-KEM-1024 key
/// (`kem::EPOCH_CONTEXT`), both under one identity signature.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeHybridKey {
    pub node: String,
    pub network: String,
    pub epoch: i64,
    pub x25519: String,
    /// base64url of the 1568-byte ML-KEM-1024 encapsulation key.
    pub mlkem: String,
    pub sig: String,
}

impl NodeHybridKey {
    pub fn issue(identity: &Seed, network: &str, epoch: i64, encryption_seed: &Seed) -> Self {
        let t = crate::crypto::OpeningKey::epoch(encryption_seed).target();
        let mlkem = b64u(t.kem.expect("an epoch key has an ML-KEM key").bytes());
        let mut record = Self {
            node: fmt_key(&identity.public()), network: network.into(), epoch, x25519: b64u(&t.x), mlkem, sig: String::new(),
        };
        record.sig = b64u(&identity.sign(&record.statement()));
        record
    }

    fn statement(&self) -> Vec<u8> {
        crate::signed("islandmail/node-hybrid/v2", &self.network, &[self.node.as_bytes(), &self.epoch.to_le_bytes(),
                      self.x25519.as_bytes(), self.mlkem.as_bytes()])
    }

    /// The wrap target, if this is `pinned`'s signed key for `network` in the interval of `now`.
    pub fn verify(&self, pinned: &PublicKey, network: &str, now: i64) -> Result<crate::crypto::Target> {
        ensure!(self.node == fmt_key(pinned) && self.network == network, "wrong node or network for encryption key");
        ensure!(self.epoch >= 0 && self.epoch == now.div_euclid(ROTATION_MS), "encryption key outside its sending interval");
        let x: [u8; 32] = b64u_decode(&self.x25519).and_then(|b| b.try_into().ok()).context("invalid X25519 key")?;
        ensure!(b64u(&x) == self.x25519, "noncanonical encryption key encoding");
        let raw = b64u_decode(&self.mlkem).context("invalid ML-KEM key")?;
        ensure!(b64u(&raw) == self.mlkem, "noncanonical ML-KEM key encoding");
        let kem = crate::kem::KemPublic::from_bytes(&raw)?;
        let sig = b64u_decode(&self.sig).context("invalid encryption key signature")?;
        ensure!(keys::verify(pinned, &self.statement(), &sig), "invalid encryption key signature");
        ensure!(StaticSecret::from([0x42; 32]).diffie_hellman(&XPublic::from(x)).was_contributory(), "low-order encryption key");
        Ok(crate::crypto::Target { x, kem: Some(kem) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_bind_identity_network_interval_and_key() {
        let node = Seed::generate();
        let next = Seed::generate();
        let key = NodeEncryptionKey::issue(&node, "net", 3, &next);
        let now = 3 * ROTATION_MS;
        assert_eq!(key.verify(&node.public(), "net", now).unwrap(), *XPublic::from(&next.x25519_secret()).as_bytes());
        assert!(key.verify(&next.public(), "net", now).is_err());
        assert!(key.verify(&node.public(), "other", now).is_err());
        assert!(key.verify(&node.public(), "net", now - 1).is_err());
        assert!(key.verify(&node.public(), "net", now + ROTATION_MS).is_err());
        let mut altered = key;
        altered.x25519 = b64u(XPublic::from(&Seed::generate().x25519_secret()).as_bytes());
        assert!(altered.verify(&node.public(), "net", now).is_err());
    }

    #[test]
    fn hybrid_records_bind_both_keys() {
        let node = Seed::generate();
        let epoch_seed = Seed::generate();
        let key = NodeHybridKey::issue(&node, "net", 3, &epoch_seed);
        let now = 3 * ROTATION_MS;
        let t = key.verify(&node.public(), "net", now).unwrap();
        let own = crate::crypto::OpeningKey::epoch(&epoch_seed).target();
        assert_eq!((t.x, t.kem), (own.x, own.kem.clone()));
        assert_eq!(key.x25519, NodeEncryptionKey::issue(&node, "net", 3, &epoch_seed).x25519, "the same epoch X25519 key");
        assert_ne!(own.kem, Some(node.kem().public()), "not the identity's ML-KEM key");
        assert!(key.verify(&epoch_seed.public(), "net", now).is_err());
        assert!(key.verify(&node.public(), "other", now).is_err());
        assert!(key.verify(&node.public(), "net", now + ROTATION_MS).is_err());
        let mut swapped = key.clone();
        swapped.mlkem = b64u(Seed::generate().kem().public().bytes());
        assert!(swapped.verify(&node.public(), "net", now).is_err());
        let mut swapped = key;
        swapped.x25519 = b64u(XPublic::from(&Seed::generate().x25519_secret()).as_bytes());
        assert!(swapped.verify(&node.public(), "net", now).is_err());
    }
}
