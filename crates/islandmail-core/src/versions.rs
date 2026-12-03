//! The formats this build reads and writes. Files and envelopes of any other version are refused.

/// The envelope version written by default: v1 (classical key wrap). This build reads v1 and v2 (hybrid,
/// post-quantum) and publishes the ML-KEM keys v2 needs, so nodes can move to writing v2 (`WRITE_V2`, config
/// `envelope_v2`) once every node reads it.
pub const ENVELOPE: u32 = 1;
/// Envelope versions this build opens.
pub const ENVELOPES_READ: [u32; 2] = [1, 2];
/// Whether a node writes envelope v2 when its config does not say (`envelope_v2`).
pub const WRITE_V2: bool = false;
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
