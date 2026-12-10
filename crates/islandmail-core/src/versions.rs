//! The formats this build reads and writes. Files and envelopes of any other version are refused.

/// The envelope version written by default: v2 (hybrid X25519 + ML-KEM-1024 key wrap, post-quantum) for readers
/// whose ML-KEM keys the writer has, v1 for an audience with one it lacks (an older node) unless the node's config
/// says `envelope_v2_only`, and never once v1 closes (`V1_CLOSES`). This build reads v1 dated before then and v2.
pub const ENVELOPE: u32 = 2;
/// Envelope versions this build opens.
pub const ENVELOPES_READ: [u32; 2] = [1, 2];
/// Whether a node signs certificates, revocations and key records for its network (`crate::signed`) when its config
/// does not say (`network_bound`). Off while networks mix releases: builds before network binding refuse them.
pub const WRITE_NETWORK_BOUND: bool = false;
/// When envelope v1 closes, for every node of this build at once: none writes v1 from then, and none accepts or
/// forwards a v1 envelope dated then or later, so an envelope's version no longer tells anything about its audience.
pub const V1_CLOSES: &str = "2027-01-15T00:00:00Z";
const V1_CLOSES_MS: i64 = 1_799_971_200_000;

/// `V1_CLOSES` in ms; a debug build takes ISLANDMAIL_TEST_V1_CLOSES_MS, so tests run nodes on either side of it.
pub fn v1_closes_ms() -> i64 {
    #[cfg(debug_assertions)]
    if let Some(ms) = std::env::var("ISLANDMAIL_TEST_V1_CLOSES_MS").ok().and_then(|v| v.parse().ok()) {
        return ms;
    }
    V1_CLOSES_MS
}

/// Trust file (`members.json`).
pub const TRUST_FILE: u32 = 1;
/// SQLite store (`PRAGMA user_version`). A node opens version 1 and moves its envelopes out of the rows.
pub const STORE: i64 = 2;
pub const SYNC: &[u8] = b"islandmail/sync/2";
/// Key event log objects (`kel`): events, receipts and kills this build reads and writes.
pub const KEL: u8 = crate::kel::VERSION;
/// Gossip topic context.
pub const GOSSIP_TOPIC: &str = "islandmail/local-trust/v2";

/// The versions a node reports (GET /api/node).
pub fn report() -> serde_json::Value {
    serde_json::json!({ "envelope": ENVELOPE, "envelopes_read": ENVELOPES_READ, "trust_file": TRUST_FILE, "store": STORE, "kel": KEL,
                        "sync": String::from_utf8_lossy(SYNC), "v1_closes": V1_CLOSES, "network_bound": true })
}

#[cfg(test)]
mod tests {
    #[test]
    fn v1_closes_at_the_stated_instant() {
        let at = time::OffsetDateTime::parse(super::V1_CLOSES, &time::format_description::well_known::Rfc3339).unwrap();
        assert_eq!((at.unix_timestamp_nanos() / 1_000_000) as i64, super::V1_CLOSES_MS);
    }
}
