//! Private encryption seeds live in a dedicated owner-only directory. Only signed public records leave it.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{ensure, Context, Result};
use islandmail_core::keys::Seed;
use islandmail_core::node_key::{NodeEncryptionKey, NodeHybridKey, ROTATION_MS};

/// Old encryption seeds are kept 14 days (four epochs a day), so mail wrapped to a recent key still opens.
const RETENTION_EPOCHS: i64 = 14 * 4;

pub struct EncryptionKeys {
    dir: PathBuf,
}

impl EncryptionKeys {
    pub fn new(data_dir: &Path) -> Result<Self> {
        let dir = data_dir.join("encryption-keys");
        crate::private_fs::create_dir(&dir)?;
        crate::private_fs::check_dir(&dir).context("encryption key directory must be private")?;
        Ok(Self { dir })
    }

    /// The current interval's signed records (its seed created on first use), after deleting seeds past retention.
    pub fn rotate(&self, identity: &Seed, network: &str, now: i64) -> Result<(NodeEncryptionKey, NodeHybridKey)> {
        let epoch = now.div_euclid(ROTATION_MS);
        ensure!(epoch >= 0, "invalid system clock");
        let cutoff = epoch - RETENTION_EPOCHS;
        let mut removed = false;
        for entry in fs::read_dir(&self.dir)? {
            let entry = entry?;
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            // A crash during atomic publication can leave a second link to a private key.
            let unpublished = name.starts_with(".islandmail-node-") && name.ends_with(".tmp");
            let stored = name.strip_suffix(".seed").and_then(|n| n.parse::<i64>().ok());
            if unpublished || stored.is_some_and(|e| e <= cutoff) {
                fs::remove_file(entry.path())?;
                removed = true;
            } else if stored.is_some_and(|e| e > epoch) {
                anyhow::bail!("clock precedes a stored encryption key");
            }
        }
        if removed { crate::private_fs::sync_dir(&self.dir)?; }
        let secret = crate::config::read_or_create_seed(&self.dir.join(format!("{epoch}.seed")))?;
        Ok((NodeEncryptionKey::issue(identity, network, epoch, &secret), NodeHybridKey::issue(identity, network, epoch, &secret)))
    }

    /// Every encryption seed still kept (epoch, seed), newest first: what opens mail wrapped to this node's keys.
    pub fn retained(&self) -> Result<Vec<(i64, Seed)>> {
        let mut out = Vec::new();
        for entry in fs::read_dir(&self.dir)? {
            let entry = entry?;
            let Some(epoch) = entry.file_name().to_str().and_then(|n| n.strip_suffix(".seed")).and_then(|n| n.parse::<i64>().ok())
                else { continue };
            out.push((epoch, crate::config::read_seed(&entry.path())?));
        }
        out.sort_by_key(|e| std::cmp::Reverse(e.0));
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rotate_reopen_and_retire_at_the_retention_boundary() -> Result<()> {
        let dir = std::env::temp_dir().join(format!("islandmail-rotation-{}", islandmail_core::b64u(&islandmail_core::random_bytes::<9>())));
        let identity = Seed::generate();
        let keys = EncryptionKeys::new(&dir)?;
        let first = keys.rotate(&identity, "net", 0)?;
        assert_eq!(EncryptionKeys::new(&dir)?.rotate(&identity, "net", ROTATION_MS - 1)?, first);
        let second = keys.rotate(&identity, "net", ROTATION_MS)?;
        assert_ne!(first.0.x25519, second.0.x25519);
        assert_ne!(first.1.mlkem, second.1.mlkem);
        assert_eq!(first.0.x25519, first.1.x25519);
        assert!(keys.rotate(&identity, "net", 0).is_err());
        let old = keys.dir.join("0.seed");
        fs::hard_link(&old, keys.dir.join(".islandmail-node-interrupted.tmp"))?;
        keys.rotate(&identity, "net", RETENTION_EPOCHS * ROTATION_MS - 1)?;
        assert!(old.is_file());
        keys.rotate(&identity, "net", RETENTION_EPOCHS * ROTATION_MS)?;
        assert!(!old.exists() && !keys.dir.join(".islandmail-node-interrupted.tmp").exists());
        assert!(keys.dir.join("1.seed").is_file());
        assert_eq!(keys.retained()?.iter().map(|(e, _)| *e).collect::<Vec<_>>(), vec![RETENTION_EPOCHS, RETENTION_EPOCHS - 1, 1], "newest first, expired gone");
        fs::remove_dir_all(dir)?;
        Ok(())
    }
}
