//! The formats this build reads and writes. Files and envelopes of any other version are refused.

/// The envelope version written by default: v2 (hybrid X25519 + ML-KEM-1024 key wrap, post-quantum) for readers
/// whose ML-KEM keys the writer has, v1 for an audience with one it lacks (an older node) unless the node's config
/// says `envelope_v2_only`. This build reads v1 and v2; config `envelope_v2: false` writes v1 only.
pub const ENVELOPE: u32 = 2;
/// Envelope versions this build opens.
pub const ENVELOPES_READ: [u32; 2] = [1, 2];
/// Whether a node writes envelope v2 when its config does not say (`envelope_v2`).
pub const WRITE_V2: bool = true;
/// Trust file (`members.json`).
pub const TRUST_FILE: u32 = 1;
/// SQLite store (`PRAGMA user_version`).
pub const STORE: i64 = 1;
pub const SYNC: &[u8] = b"islandmail/sync/2";
/// Gossip topic context.
pub const GOSSIP_TOPIC: &str = "islandmail/local-trust/v2";

/// The versions a node reports (GET /api/node).
pub fn report() -> serde_json::Value {
    serde_json::json!({ "envelope": ENVELOPE, "envelopes_read": ENVELOPES_READ, "trust_file": TRUST_FILE, "store": STORE,
                        "sync": String::from_utf8_lossy(SYNC) })
}
