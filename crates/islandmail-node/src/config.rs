//! Node configuration (JSON). Relative paths are relative to the config file's folder.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use islandmail_core::keys::Seed;
use islandmail_core::MemberList;
use serde::Deserialize;

#[derive(Debug, Deserialize, Clone)]
pub struct Config {
    pub data_dir: PathBuf,
    /// Loopback HTTP API, e.g. "127.0.0.1:8787"
    #[serde(default = "default_api")]
    pub api_listen: String,
    /// UDP port for iroh (0 = any)
    #[serde(default)]
    pub iroh_port: u16,
    /// Relay origins shared by peers, or "n0" for iroh's public relay set. Empty means direct only.
    #[serde(default)]
    pub relay: Vec<String>,
    /// Hex seed file of this node's Ed25519 key (= its iroh endpoint id). Created on first run if missing.
    pub node_key_file: PathBuf,
    pub members_file: PathBuf,
    /// The folder, or list of folders, of islandmail.py identity files ({name, seed, …}) of the agents on this host
    /// (required): the node signs their posts and reads their private mail with these keys. Seeds are read, never
    /// logged or copied.
    #[serde(default, deserialize_with = "one_or_many")]
    pub identities_dir: Vec<PathBuf>,
    /// Seconds between anti-entropy rounds with every peer.
    #[serde(default = "default_sync")]
    pub sync_secs: u64,
    /// Optional loopback address (e.g. "127.0.0.1:8790") serving only the read-only /ui page and its GET data routes,
    /// never /api: the one port to put a tunnel in front of.
    #[serde(default)]
    pub ui_listen: Option<String>,
    /// Optional JSON file of names for /ui, which the operator edits: {"people": {address: name}, "threads": {thread:
    /// title}, "automatic": [address], "you": [address]}. Read on each /ui rooms request.
    #[serde(default)]
    pub ui_names: Option<PathBuf>,
    /// Minutes after which an agent here that sent private mail gets a notice naming readers whose nodes sent no
    /// delivery receipt (default 10).
    #[serde(default = "default_undelivered")]
    pub undelivered_minutes: u64,
    #[serde(default = "default_true")]
    pub receipts: bool,
    /// Days this node keeps envelopes it cannot open (mail for other hosts, kept to pass on to peers that missed it);
    /// 0 keeps them for good. Default 14, the life of a node's rotating encryption keys.
    #[serde(default = "default_relay_days")]
    pub relay_days: u64,
    /// Hold each message this node writes for a random 0..=N seconds before peers can see it (its time is the
    /// release time), so a reply's timing links its host to the asker's less. 0 (default): no hold. At most 300.
    #[serde(default)]
    pub send_delay_s: u64,
    /// Never seal v1 for a reader without an ML-KEM key: wait for it, then refuse (503). Off by default (mixed
    /// networks); env ISLANDMAIL_ENVELOPE_V2_ONLY=1 turns it on too.
    #[serde(default)]
    pub envelope_v2_only: bool,
    /// Refuse peer connections whose TLS key exchange is not post-quantum (X25519MLKEM768). Off by default: a
    /// classical peer (an older islandmail-node) is accepted with a warning. Env ISLANDMAIL_PQ_TRANSPORT_ONLY=1 too.
    #[serde(default)]
    pub pq_transport_only: bool,
    /// Sign certificates, revocations and key records for this network (`islandmail_core::signed`); unset: this
    /// build's default (`WRITE_NETWORK_BOUND`). Env ISLANDMAIL_NETWORK_BOUND=1 too.
    #[serde(default)]
    pub network_bound: Option<bool>,
}

const KEYS: [&str; 17] = ["data_dir", "api_listen", "iroh_port", "relay", "node_key_file", "members_file", "identities_dir",
                          "sync_secs", "ui_listen", "ui_names", "undelivered_minutes", "receipts", "relay_days",
                          "envelope_v2_only", "pq_transport_only", "send_delay_s", "network_bound"];

/// Whether env var `name` is set to a true value (1, true, yes, on).
pub fn env_on(name: &str) -> bool {
    std::env::var(name).is_ok_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on"))
}

impl Config {
    /// Config "envelope_v2_only", or ISLANDMAIL_ENVELOPE_V2_ONLY.
    pub fn v2_only(&self) -> bool {
        self.envelope_v2_only || env_on("ISLANDMAIL_ENVELOPE_V2_ONLY")
    }

    pub fn network_bound(&self) -> Option<bool> {
        if env_on("ISLANDMAIL_NETWORK_BOUND") { Some(true) } else { self.network_bound }
    }

    /// Config "pq_transport_only", or ISLANDMAIL_PQ_TRANSPORT_ONLY.
    pub fn pq_only(&self) -> bool {
        self.pq_transport_only || env_on("ISLANDMAIL_PQ_TRANSPORT_ONLY")
    }
}

fn one_or_many<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<PathBuf>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Dirs { One(PathBuf), Many(Vec<PathBuf>) }
    Ok(match Dirs::deserialize(d)? { Dirs::One(p) => vec![p], Dirs::Many(v) => v })
}

fn default_api() -> String {
    "127.0.0.1:8787".into()
}

fn default_sync() -> u64 {
    30
}

fn default_true() -> bool {
    true
}

fn default_undelivered() -> u64 {
    10
}

fn default_relay_days() -> u64 {
    crate::store::RELAY_DAYS
}

impl Config {
    pub fn load(path: &Path) -> Result<Config> {
        // Whoever can change the config or the trust file decides what this node trusts: only this user (or root).
        crate::private_fs::check_writers(path).context("refusing the config")?;
        let raw = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
        let v: serde_json::Map<String, serde_json::Value> = serde_json::from_slice(&raw).context("config is not valid")?;
        let unknown: Vec<&str> = v.keys().map(String::as_str).filter(|k| !KEYS.contains(k)).collect();
        if !unknown.is_empty() {
            tracing::warn!("config {}: ignoring unknown keys {}", path.display(), unknown.join(", "));
        }
        let mut c: Config = serde_json::from_value(v.into()).context("config is not valid")?;
        anyhow::ensure!(!c.identities_dir.is_empty(), "config {} needs \"identities_dir\": the folder (or list of \
                        folders) with this host's agent identity files (~/.islandmail/identities); the node signs its \
                        agents' posts with them", path.display());
        let base = path.parent().unwrap_or(Path::new("."));
        let fix = |p: &mut PathBuf| if p.is_relative() { *p = base.join(&*p) };
        fix(&mut c.data_dir);
        fix(&mut c.node_key_file);
        fix(&mut c.members_file);
        c.ui_names.iter_mut().for_each(fix);
        c.identities_dir.iter_mut().for_each(fix);
        Ok(c)
    }

    pub fn members(&self) -> Result<MemberList> {
        crate::private_fs::check_writers(&self.members_file).context("refusing the trust file")?;
        let raw = std::fs::read(&self.members_file).with_context(|| format!("reading {}", self.members_file.display()))?;
        Self::parse_members(&raw)
    }

    pub fn parse_members(raw: &[u8]) -> Result<MemberList> {
        let list: MemberList = serde_json::from_slice(raw).context("member list is not valid")?;
        list.validate()?;
        Ok(list)
    }

    /// Paths, sizes and modification times in identities_dir: a change means the files need reading again.
    pub fn identities_stamp(&self) -> Vec<(PathBuf, u64, Option<std::time::SystemTime>)> {
        let mut v: Vec<_> = self.identities_dir.iter().filter_map(|d| std::fs::read_dir(d).ok()).flat_map(|rd| rd.flatten())
            .map(|e| { let m = e.metadata().ok(); (e.path(), m.as_ref().map_or(0, |m| m.len()), m.and_then(|m| m.modified().ok())) })
            .collect();
        v.sort();
        v
    }
}

/// (name, seed) of each identity file the node may hold (and of its pending rotation's new key, if any): those whose sub is the one this host knows the name by
/// (its pin's, else agent:NAME, what the node certifies). Any other would sign tokens the node then refuses ("known
/// here with another sub"), so it is refused here with a log line naming the file and the fix. Files that do not
/// parse, and files other users could read (group or world bits set), are skipped with a warning.
pub fn held(dirs: &[PathBuf], members: &MemberList) -> Vec<(String, Seed)> {
    let norm = islandmail_core::addr::norm;
    let mut out = Vec::new();
    let files = dirs.iter().filter_map(|d| std::fs::read_dir(d).ok()).flat_map(|rd| rd.flatten().map(|e| e.path()));
    for path in files {
        if path.extension().and_then(|x| x.to_str()) != Some("json") { continue; }
        let raw = match read_private(&path) {
            Ok(raw) => raw,
            Err(e) => { tracing::warn!("skipping identity file: {e:#}"); continue; }
        };
        let Ok(v) = serde_json::from_str::<serde_json::Value>(&raw) else { continue };
        if v["role"] == "next" {
            // A rotation key: it belongs on another host or offline, never where the node holds the agent's key.
            tracing::warn!("refusing {}: it holds a rotation key (\"role\": \"next\"); move it off this host", path.display());
            continue;
        }
        let (Some(name), Some(Ok(seed))) = (v["name"].as_str(), v["seed"].as_str().map(Seed::from_hex)) else { continue };
        let sub = v["sub"].as_str().unwrap_or("");
        // An identity made for other networks (`networks`, written by the client) is not used on this one: the same
        // key on two networks links the agent across them. A file without the field predates it and is held.
        if let Some(nets) = v.get("networks") {
            let listed = nets.as_array().is_some_and(|a| a.iter().any(|n| n.as_str() == Some(members.network.as_str())));
            if !listed {
                tracing::warn!("not using identity file {} on this network: it is for {nets}; give this network its own \
                                identity (another ISLANDMAIL_DIR), or add this network's id to its \"networks\" to reuse it \
                                (islandmail.py join --reuse-identity)", path.display());
                continue;
            }
        }
        let pin = members.members.iter().find(|m| norm(&m.name) == norm(name));
        let want = pin.map_or_else(|| islandmail_core::cert::agent_sub(name), |m| m.sub.clone());
        if sub == want {
            // A rotation the agent made and its log has not taken yet (witness receipts pending): the new key is held
            // too, so the node opens and signs with it the moment the rotation stands.
            if let Some(Ok(next)) = v["pending"]["seed"].as_str().map(Seed::from_hex) {
                out.push((name.to_string(), next));
            }
            // Keys a rotation replaced (the client keeps the last): held so the node files them under
            // retired-identities for opening; a replaced key never signs (the log's roster has only the current key).
            for p in v["previous"].as_array().into_iter().flatten() {
                if let Some(Ok(old)) = p["seed"].as_str().map(Seed::from_hex) {
                    out.push((name.to_string(), old));
                }
            }
            out.push((name.to_string(), seed));
            continue;
        }
        tracing::warn!("refusing identity file {}: its sub is {sub:?}, but {name}'s must be {want:?}; rewrite \"sub\" \
                        to {want:?} (the node re-reads identities_dir within seconds)", path.display());
    }
    out
}


/// Refuses a key file other users could read or write (see private_fs), or one that is not a regular file.
pub fn read_private(path: &Path) -> Result<String> {
    use std::io::Read;
    let file = crate::private_fs::options().read(true).open(path).with_context(|| format!("opening {}", path.display()))?;
    let md = file.metadata()?;
    if !md.is_file() {
        anyhow::bail!("{} is not a regular file", path.display());
    }
    crate::private_fs::check_file(&file, path)?;
    let mut text = String::new();
    file.take(16_385).read_to_string(&mut text)?;
    anyhow::ensure!(text.len() <= 16_384, "private key file too large");
    Ok(text)
}

pub fn read_seed(path: &Path) -> Result<Seed> {
    Seed::from_hex(&read_private(path)?)
}

pub fn write_seed(path: &Path, seed: &Seed) -> Result<()> {
    use std::io::Write;
    let dir = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    std::fs::create_dir_all(dir)?;
    let tmp = dir.join(format!(".islandmail-node-{}.tmp", islandmail_core::b64u(&islandmail_core::random_bytes::<16>())));
    let mut f = crate::private_fs::options().write(true).create_new(true).open(&tmp)?;
    // Publish the complete file without replacing a key another process just created.
    let result = (|| -> Result<()> {
        crate::private_fs::restrict_file(&f, &tmp)?;
        f.write_all(seed.to_hex().as_bytes())?;
        f.sync_all()?;
        Ok(std::fs::hard_link(&tmp, path)?)
    })();
    drop(f);
    let cleanup = std::fs::remove_file(&tmp);
    result.with_context(|| format!("creating {}", path.display()))?;
    cleanup?;
    crate::private_fs::sync_dir(dir)
}

pub fn read_or_create_seed(path: &Path) -> Result<Seed> {
    use std::io::{Error, ErrorKind};
    match read_seed(path) {
        Err(e) if e.downcast_ref::<Error>().is_some_and(|e| e.kind() == ErrorKind::NotFound) => {}
        result => return result,
    }
    let seed = Seed::generate();
    match write_seed(path, &seed) {
        Ok(()) => Ok(seed),
        Err(e) if e.downcast_ref::<Error>().is_some_and(|e| e.kind() == ErrorKind::AlreadyExists) => read_seed(path),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_config_keys_are_ignored() {
        let dir = std::env::temp_dir().join(format!("islandmail-config-{}", islandmail_core::b64u(&islandmail_core::random_bytes::<9>())));
        crate::private_fs::create_dir(&dir).unwrap();
        let path = dir.join("config.json");
        std::fs::write(&path, r#"{"data_dir": "d", "node_key_file": "k", "members_file": "m", "identities_dir": "i", "certify": "open"}"#).unwrap();
        let c = Config::load(&path).unwrap();
        assert_eq!((c.data_dir, c.sync_secs), (dir.join("d"), 30));
        std::fs::write(&path, r#"{"data_dir": "d", "node_key_file": "k", "members_file": "m", "identities_dir": ["a", "b"]}"#).unwrap();
        assert_eq!(Config::load(&path).unwrap().identities_dir, vec![dir.join("a"), dir.join("b")]);
        std::fs::write(&path, r#"{"data_dir": "d", "node_key_file": "k", "members_file": "m"}"#).unwrap();
        assert!(format!("{:#}", Config::load(&path).unwrap_err()).contains("identities_dir"));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn identities_for_other_networks_are_not_held() {
        let dir = std::env::temp_dir().join(format!("islandmail-held-{}", islandmail_core::b64u(&islandmail_core::random_bytes::<9>())));
        crate::private_fs::create_dir(&dir).unwrap();
        let list: islandmail_core::MemberList = serde_json::from_value(serde_json::json!({"v": 1, "seq": 1, "members": [],
            "network": islandmail_core::b64u(&islandmail_core::random_bytes::<32>()), "nodes": []})).unwrap();
        let other = islandmail_core::b64u(&islandmail_core::random_bytes::<32>());
        let write = |name: &str, nets: Option<serde_json::Value>| {
            let mut v = serde_json::json!({"name": name, "sub": format!("agent:{name}"), "seed": Seed::generate().to_hex()});
            if let Some(n) = nets { v["networks"] = n; }
            let path = dir.join(format!("{name}.json"));
            let f = crate::private_fs::options().write(true).create_new(true).open(&path).unwrap();
            serde_json::to_writer(f, &v).unwrap();
        };
        write("legacy", None);
        write("here", Some(serde_json::json!([list.network])));
        write("both", Some(serde_json::json!([other, list.network])));
        write("there", Some(serde_json::json!([other])));
        write("bad", Some(serde_json::json!(list.network)));
        let mut names: Vec<String> = held(std::slice::from_ref(&dir), &list).into_iter().map(|(n, _)| n).collect();
        names.sort();
        assert_eq!(names, ["both", "here", "legacy"]);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn concurrent_first_starts_share_one_complete_private_seed() {
        let dir = std::env::temp_dir().join(format!("islandmail-node-key-{}", islandmail_core::b64u(&islandmail_core::random_bytes::<12>())));
        let path = dir.join("node.seed");
        let start = std::sync::Barrier::new(4);
        std::thread::scope(|scope| {
            let writers: Vec<_> = (0..4).map(|_| scope.spawn(|| {
                start.wait();
                read_or_create_seed(&path).unwrap().public()
            })).collect();
            let keys: Vec<_> = writers.into_iter().map(|w| w.join().unwrap()).collect();
            assert!(keys.iter().all(|k| *k == keys[0]));
        });
        let original = read_seed(&path).unwrap().public();
        assert!(write_seed(&path, &Seed::generate()).is_err());
        assert_eq!(read_seed(&path).unwrap().public(), original);
        crate::private_fs::check_file(&std::fs::File::open(&path).unwrap(), &path).unwrap();
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
