//! Authenticated direct-peer replication. Gossip announces envelopes and periodic sync reconciles
//! envelope IDs and referenced attachment blobs between locally trusted peers.

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use bytes::Bytes;
use futures::StreamExt;
use iroh::address_lookup::memory::MemoryLookup;
use iroh::endpoint::{presets, AfterHandshakeOutcome, BeforeConnectOutcome, Connection, EndpointHooks, WeakConnectionHandle};
use iroh::protocol::{AcceptError, ProtocolHandler, Router};
use iroh::{Endpoint, EndpointAddr, EndpointId, RelayMap, RelayMode, RelayUrl, SecretKey};
use iroh_gossip::api::{Event, GossipSender};
use iroh_gossip::net::{Gossip, GOSSIP_ALPN};
use iroh_gossip::proto::{HyparviewConfig, TopicId};
use islandmail_core::keys::parse_key;
use islandmail_core::Envelope;
use serde::{Deserialize, Serialize};
use tokio::sync::{broadcast, mpsc};

use crate::config::Config;
use crate::node::Node;

pub const SYNC_ALPN: &[u8] = islandmail_core::versions::SYNC;
/// The one protocol a key that is not on the trust file may use: present a reply to this node's invite (invite.rs).
pub const JOIN_ALPN: &[u8] = b"islandmail/join/1";
const MAX_GOSSIP: usize = 1 << 20;
/// HyParView neighbour slots. iroh-gossip's default of 5 is below our networks' node counts, and every periodic join
/// from a node outside a full view evicts a random neighbour, which rejoins and evicts another: neighbours flap. Above
/// the node count none is evicted; larger networks keep partial views. Local only: no message carries these sizes.
const ACTIVE_VIEW: usize = 32;
const PASSIVE_VIEW: usize = 64;
const MAX_REQ: usize = 1 << 20;
/// Large enough for a `blob` answer: an encrypted attachment (MAX_FILE + 40 bytes) in base64 inside JSON.
const MAX_RESP: usize = 4 * islandmail_core::crypto::blob_len(crate::node::MAX_FILE).div_ceil(3) + (1 << 20);
const IDS_PER_GET: usize = 200;
/// Most identity ML-KEM key records taken from one sync answer.
const MAX_KEMS: usize = 4096;
/// Most relayed node hybrid records one sync answer carries (one per member node).
const MAX_HYBRID_KEYS: usize = 1000;
/// A `get` answer stops adding envelopes past this many bytes (it always carries at least one), so it stays under
/// 64 MiB even when every envelope is near the size limit (200 of those are ~110 MiB); the asker requests the rest.
const GET_BUDGET: usize = 32 << 20;
#[derive(Serialize, Deserialize, Debug)]
#[serde(rename_all = "lowercase")]
enum Req {
    Days,
    Ids { day: String, after: String },
    Get { ids: Vec<String> },
    Blob { id: String },
    /// Every certificate and revocation the peer holds (synced before envelopes, which may need them).
    Certs,
    CertsFor { issuer: String },
    /// For each (day, `anchor::digest` of the asker's anchors for it), at most ANCHOR_DAYS_PER_REQ: every anchor held
    /// for the days where the digest differs. Sent only to peers that set `day_anchors`.
    Anchors { days: Vec<(String, String)> },
    /// A page of a settled day's anchored id set (`Store::anchored_ids`), to prove a fixed day. Only to `day_anchors`
    /// peers.
    DayIds { day: String, after: String },
    /// The receipts the peer holds for this node, having taken `ack` (message, agent, kind) from its last answer.
    Receipts { ack: Vec<crate::store::ReceiptKey> },
    /// Key event log objects after a position from an earlier answer (only peers that sent `kel_more` are asked).
    Kel { after: i64 },
}

const ANCHOR_DAYS_PER_REQ: usize = 16;

#[derive(Serialize, Deserialize, Debug, Default)]
struct Resp {
    #[serde(default)]
    days: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    encryption_key: Option<islandmail_core::node_key::NodeEncryptionKey>,
    /// For `certs`: this node's current hybrid (X25519 + ML-KEM-1024) encryption key, for envelope v2.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    hybrid_key: Option<islandmail_core::node_key::NodeHybridKey>,
    /// For `certs`: the ML-KEM keys of this node's identity and the agent identities it holds, each signed by that
    /// identity (envelope v2 wraps to them where v1 wraps to the identity's X25519 key).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    kems: Vec<islandmail_core::kem::IdentityKem>,
    /// For `certs`: other nodes' current hybrid records this node holds, each signed by its node, so a writer wraps to
    /// a reader node's epoch key (forward secrecy) even when the two do not sync directly.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    hybrid_keys: Vec<islandmail_core::node_key::NodeHybridKey>,
    #[serde(default)]
    ids: Vec<String>,
    #[serde(default)]
    envelopes: Vec<String>,
    #[serde(default)]
    blob: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    certs: Vec<islandmail_core::Cert>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    revocations: Vec<islandmail_core::Revocation>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    more_trust: bool,
    /// For `certs` and `kel`: key event log objects (events, receipts, kills; base64url), in the order the peer took
    /// them, from `kel_after` on. Older nodes skip the field and never ask for more.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    kel: Vec<String>,
    /// More objects follow from this position (ask with `kel`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    kel_more: Option<i64>,
    /// For `get`: how many of the requested ids this answer covers (the rest did not fit; ask again for them).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    taken: Option<usize>,
    /// For `certs`: what this node does that its peers must know, by name (`CAPS`). A new one is a new name, not a
    /// new field. Builds before the list sent one boolean each (the three below), sent and read only until v1
    /// closes, which cuts those builds off anyway (`Resp::can`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    caps: Vec<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    receipts: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    day_anchors: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    anchors: Vec<islandmail_core::anchor::Anchor>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    fetches_receipts: bool,
    /// For `receipts`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    held: Vec<crate::store::HeldReceipt>,
    /// For `receipts`: filler bringing every answer to RECEIPTS_ANSWER bytes.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pad: String,
}

/// The TLS key exchange peer connections use: hybrid X25519 + ML-KEM-768 (post-quantum), so recorded peer traffic
/// stays sealed against a future quantum computer or a break of X25519 alone. Offered first, so two nodes of this
/// release always agree on it; a classical peer (an older node) is accepted with a warning unless `pq_transport_only`.
pub const PEER_KEY_EXCHANGE: rustls::NamedGroup = rustls::NamedGroup::X25519MLKEM768;

/// TLS for iroh: aws-lc-rs, hybrid group first. The classical groups after it are offered only so TLS to relay and
/// DNS-over-HTTPS servers (which iroh runs with this same provider) works with servers that lack ML-KEM; those carry
/// no peer plaintext (peer QUIC through a relay is end-to-end encrypted). `PostQuantumGate` watches (or, strict,
/// holds) every peer connection to PEER_KEY_EXCHANGE.
pub fn crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    use rustls::crypto::aws_lc_rs::{default_provider, kx_group};
    Arc::new(rustls::crypto::CryptoProvider {
        kx_groups: vec![kx_group::X25519MLKEM768, kx_group::X25519, kx_group::SECP256R1, kx_group::SECP384R1],
        ..default_provider()
    })
}

/// Every endpoint this node binds: the provider above and the post-quantum gate (`strict`: config
/// `pq_transport_only`, refuse classical peers; otherwise accept them with a warning).
pub fn endpoint_builder(strict: bool) -> iroh::endpoint::Builder {
    Endpoint::builder(presets::Minimal).crypto_provider(crypto_provider())
        .hooks(PostQuantumGate { strict, warned: Default::default() })
}

/// The key exchange group a connection's TLS handshake negotiated.
pub fn key_exchange(conn: &Connection) -> Option<rustls::NamedGroup> {
    conn.handshake_data()?.downcast::<noq_proto::crypto::rustls::HandshakeData>().ok()?.negotiated_key_exchange_group
}

/// Every peer connection, both directions and every protocol (join too), whose handshake did not use
/// PEER_KEY_EXCHANGE (a node built before it: ring, classical only): strict, it is closed with a reason that says to
/// upgrade; otherwise it is accepted and the peer named in a warning (once an hour per peer), so a network can move
/// to this release one node at a time.
#[derive(Debug, Clone)]
struct PostQuantumGate {
    strict: bool,
    warned: Arc<std::sync::Mutex<std::collections::HashMap<EndpointId, std::time::Instant>>>,
}

/// Close code for a peer whose TLS key exchange was not post-quantum (HTTP's "426 Upgrade Required").
const NOT_POST_QUANTUM: u32 = 426;

impl EndpointHooks for PostQuantumGate {
    async fn after_handshake<'a>(&'a self, conn: &'a Connection) -> AfterHandshakeOutcome {
        match key_exchange(conn) {
            Some(PEER_KEY_EXCHANGE) => AfterHandshakeOutcome::accept(),
            group if !self.strict => {
                let peer = conn.remote_id();
                let fresh = {
                    let mut w = self.warned.lock().unwrap();
                    let fresh = w.get(&peer).is_none_or(|t| t.elapsed() > Duration::from_secs(3600));
                    if fresh {
                        w.retain(|_, t| t.elapsed() < Duration::from_secs(3600));
                        w.insert(peer, std::time::Instant::now());
                    }
                    fresh
                };
                if fresh {
                    tracing::warn!("connection with {} uses classical TLS key exchange ({group:?}), not post-quantum: \
                                    an older islandmail-node; upgrade it (pq_transport_only refuses such peers)",
                                   peer.fmt_short());
                }
                AfterHandshakeOutcome::accept()
            }
            group => {
                tracing::info!("refused connection with {} over {group:?}: not post-quantum (an older islandmail-node?)",
                               conn.remote_id().fmt_short());
                AfterHandshakeOutcome::Reject {
                    error_code: NOT_POST_QUANTUM.into(),
                    reason: b"post-quantum TLS key exchange (X25519MLKEM768) required: upgrade islandmail-node".to_vec(),
                }
            }
        }
    }
}

/// Rejects every connection (both directions) from or to a key that is not a node on the current member list, and
/// keeps weak handles of the ones it accepts so a node removed from the list later loses them too (the check alone
/// runs only at the handshake: a removed node's open gossip connection would keep receiving every envelope).
#[derive(Debug, Clone)]
struct MemberGate {
    node: Arc<Node>,
    open: Arc<std::sync::Mutex<Vec<WeakConnectionHandle>>>,
    /// Non-member keys already logged at info (later attempts are debug): a peer whose own trust file lists this node
    /// keeps dialing, which is routine (README) and would otherwise fill the log.
    refused: Arc<std::sync::Mutex<std::collections::HashSet<EndpointId>>>,
}

impl MemberGate {
    /// Closes every open connection whose peer is no longer a node on the current list. Returns how many.
    fn close_removed(&self) -> usize {
        let members = self.node.members.read().unwrap().clone();
        let mut closed = 0;
        self.open.lock().unwrap().retain(|w| match w.upgrade() {
            None => false,
            Some(c) if members.is_node(c.remote_id().as_bytes()) => true,
            Some(c) => {
                tracing::warn!("closing connection to {}: no longer on the member list", c.remote_id().fmt_short());
                c.close(403u32.into(), b"removed from the member list");
                closed += 1;
                false
            }
        });
        closed
    }
}

impl EndpointHooks for MemberGate {
    async fn before_connect<'a>(&'a self, addr: &'a EndpointAddr, alpn: &'a [u8]) -> BeforeConnectOutcome {
        if alpn == JOIN_ALPN || self.node.members.read().unwrap().is_node(addr.id.as_bytes()) {
            BeforeConnectOutcome::Accept
        } else {
            BeforeConnectOutcome::Reject
        }
    }

    async fn after_handshake<'a>(&'a self, conn: &'a Connection) -> AfterHandshakeOutcome {
        let id = conn.remote_id();
        if conn.alpn() == JOIN_ALPN {
            // Not kept in `open`: JoinProto answers one request and closes.
            return AfterHandshakeOutcome::accept();
        }
        let members = self.node.members.read().unwrap();
        if members.is_node(id.as_bytes()) {
            let mut open = self.open.lock().unwrap();
            open.retain(|w| w.upgrade().is_some());
            open.push(conn.weak_handle());
            AfterHandshakeOutcome::accept()
        } else {
            let mut seen = self.refused.lock().unwrap();
            if seen.len() < 10_000 && seen.insert(id) {
                tracing::info!("refused connection from non-member {} (later ones at debug)", id.fmt_short());
            } else {
                tracing::debug!("refused connection from non-member {}", id.fmt_short());
            }
            AfterHandshakeOutcome::Reject { error_code: 403u32.into(), reason: b"not a member node".to_vec() }
        }
    }
}

/// JOIN_ALPN: one request of at most MAX_JOIN_REQUEST bytes within 10 s, one answer, then the connection closes.
#[derive(Debug, Clone)]
struct JoinProto {
    node: Arc<Node>,
    /// Any key may open a join connection and hold it for the 10 s request timeout; past this many at once, a new one
    /// is closed at once, so keys made by the thousand cannot pile up connection state.
    slots: Arc<tokio::sync::Semaphore>,
}

const MAX_JOINS: usize = 16;

impl JoinProto {
    fn new(node: Arc<Node>) -> Self {
        JoinProto { node, slots: Arc::new(tokio::sync::Semaphore::new(MAX_JOINS)) }
    }
}

impl ProtocolHandler for JoinProto {
    async fn accept(&self, conn: Connection) -> Result<(), AcceptError> {
        let Ok(_slot) = self.slots.clone().try_acquire_owned() else {
            conn.close(429u32.into(), b"too many joins at once; try again soon");
            return Ok(());
        };
        let peer = *conn.remote_id().as_bytes();
        let node = self.node.clone();
        let res = tokio::time::timeout(Duration::from_secs(10), async {
            let (mut send, mut recv) = conn.accept_bi().await?;
            let req = recv.read_to_end(crate::invite::MAX_JOIN_REQUEST).await?;
            let resp = tokio::task::spawn_blocking(move || crate::invite::handshake(&node, &peer, &req)).await?;
            send.write_all(&resp).await?;
            send.finish()?;
            conn.closed().await;
            anyhow::Ok(())
        }).await;
        if let Ok(Err(e)) = res { tracing::debug!("join handshake from {}: {e:#}", conn.remote_id().fmt_short()); }
        conn.close(0u32.into(), b"done");
        Ok(())
    }
}

/// What `join` needs to dial an inviting node directly.
#[derive(Debug, Clone)]
pub struct Dialer {
    endpoint: Endpoint,
    lookup: MemoryLookup,
    relays: Vec<RelayUrl>,
}

/// Presents `reply` to the inviting node `to` on JOIN_ALPN and returns its answer, or why it could not be reached
/// within `wait`.
pub async fn dial_join(node: &Node, to: &islandmail_core::NodeEntry, reply: &str, wait: Duration) -> crate::invite::Outcome {
    use crate::invite::Outcome;
    let Some(d) = node.dialer.lock().unwrap().clone() else { return Outcome::Unreachable("the network is not up".into()) };
    let Ok(id) = parse_key(&to.key).map_err(|_| ()).and_then(|k| EndpointId::from_bytes(&k).map_err(|_| ())) else {
        return Outcome::Unreachable("invalid node key".into());
    };
    d.lookup.set_endpoint_info(addr_of(id, &to.addrs, &d.relays));
    let attempt = async {
        let conn = d.endpoint.connect(EndpointAddr::new(id), JOIN_ALPN).await?;
        let (mut send, mut recv) = conn.open_bi().await?;
        send.write_all(reply.as_bytes()).await?;
        send.finish()?;
        let resp = recv.read_to_end(64 * 1024).await?;
        conn.close(0u32.into(), b"done");
        anyhow::Ok(serde_json::from_slice::<serde_json::Value>(&resp)?)
    };
    match tokio::time::timeout(wait, attempt).await {
        Ok(Ok(v)) => Outcome::Answered(v),
        Ok(Err(e)) => Outcome::Unreachable(format!("{e:#}")),
        Err(_) => Outcome::Unreachable(format!("no answer within {} s", wait.as_secs())),
    }
}

#[derive(Debug, Clone)]
struct SyncProto {
    node: Arc<Node>,
}

impl ProtocolHandler for SyncProto {
    async fn accept(&self, conn: Connection) -> Result<(), AcceptError> {
        loop {
            let Ok((mut send, mut recv)) = conn.accept_bi().await else { return Ok(()) };
            let node = self.node.clone();
            let peer = *conn.remote_id().as_bytes();
            // Membership is checked at the handshake; a node taken off a newer member list must also lose a
            // connection it already had, so check again on every request.
            if !node.members.read().unwrap().is_node(&peer) {
                tracing::warn!("closing sync connection of {}: no longer a member node", conn.remote_id().fmt_short());
                conn.close(403u32.into(), b"not a member node");
                return Ok(());
            }
            let req = tokio::time::timeout(Duration::from_secs(30), recv.read_to_end(MAX_REQ)).await
                .map_err(AcceptError::from_err)?.map_err(AcceptError::from_err)?;
            let resp = tokio::task::spawn_blocking(move || answer(&node, &peer, &req))
                .await
                .map_err(AcceptError::from_err)?
                .map_err(|e| AcceptError::from_boxed(e.into()))?;
            send.write_all(&resp).await.map_err(AcceptError::from_err)?;
            send.finish().map_err(AcceptError::from_err)?;
        }
    }
}

impl std::fmt::Debug for Node {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Node")
    }
}

/// `peer`: the asking node's key (its iroh endpoint id is its Ed25519 node key).
pub fn answer(node: &Node, peer: &[u8; 32], req: &[u8]) -> Result<Vec<u8>> {
    anyhow::ensure!(node.members.read().unwrap().is_node(peer), "peer removed from membership");
    let (network, req): (String, Req) = serde_json::from_slice(req).context("bad sync request")?;
    anyhow::ensure!(network == node.members.read().unwrap().network, "different network");
    let mut r = Resp::default();
    match req {
        Req::Days => r.days = node.store.served_day_hashes(&node.served())?,
        Req::Ids { day, after } => r.ids = node.store.ids_for_day(&day, &after, IDS_PER_GET, &node.served())?,
        Req::Get { ids } => {
            let ids: Vec<String> = ids.into_iter().take(IDS_PER_GET).collect();
            let (envelopes, taken) = get_within(node, &ids, GET_BUDGET)?;
            r.envelopes = envelopes;
            r.taken = Some(taken);
        }
        Req::Blob { id } => r.blob = node.store.served_blob(&id, &node.served())?.map(|b| islandmail_core::b64u(&b)),
        Req::Certs => {
            // A node with receipts off counts as one that sends, reads and fetches none.
            r.announce(CAPS.iter().filter(|c| !node.opts.no_receipts || !c.contains("receipts")).copied(), islandmail_core::now_millis());
            r.encryption_key = node.current_encryption_key();
            r.hybrid_key = node.current_hybrid_key();
            r.kems = node.kem_records();
            let epoch = islandmail_core::now_millis().div_euclid(islandmail_core::node_key::ROTATION_MS);
            r.hybrid_keys = node.store.hybrid_keys_at(epoch, MAX_HYBRID_KEYS)?;
            (r.certs, r.revocations, r.more_trust) = node.store.sync_trust(None, crate::store::MAX_SYNC_CERTS)?;
            let (kel, last, more) = node.store.kel_page(0)?;
            (r.kel, r.kel_more) = (kel, more.then_some(last));
        }
        Req::Kel { after } => {
            let (kel, last, more) = node.store.kel_page(after)?;
            (r.kel, r.kel_more) = (kel, more.then_some(last));
        }
        Req::Receipts { mut ack } => {
            // A peer that fetches reads and sends them (a node with receipts off fetches none), even if this node
            // never reaches it to hear so in `certs`.
            let key = islandmail_core::keys::fmt_key(peer);
            node.store.set_fetches_receipts(&key)?;
            node.receipt_node(&key);
            ack.truncate(IDS_PER_GET);
            r.held = node.store.fetch_receipts(&key, &ack, IDS_PER_GET)?;
            pad_receipts(&mut r)?;
        }
        Req::CertsFor { issuer } => {
            (r.certs, r.revocations, r.more_trust) = node.store.sync_trust(Some(&issuer), crate::store::MAX_CERTS_PER_NODE as usize)?;
        }
        Req::Anchors { days } => for (day, digest) in days.into_iter().take(ANCHOR_DAYS_PER_REQ) {
            let held = node.store.anchors(&[day])?;
            if islandmail_core::anchor::digest(&held) != digest {
                r.anchors.extend(held);
            }
        },
        Req::DayIds { day, after } => {
            // Only a settled day: an open one could list this node's own held mail (dated ahead) before its time.
            let end = islandmail_core::anchor::day_end_ms(&day)?;
            if end + islandmail_core::anchor::SETTLE_MS <= islandmail_core::now_millis() {
                r.ids = node.store.anchored_ids(&day, &after, IDS_PER_GET)?;
            }
        }
    }
    Ok(serde_json::to_vec(&r)?)
}

/// What this node can do, as `certs` answers name it: "receipts" (it sends and reads receipts, so peers send it theirs
/// and expect its delivery receipts), "fetches_receipts" (it fetches its agents' receipts with `receipts`; older builds
/// take them as mail) and "day_anchors" (it takes the `anchors` and `dayids` requests).
const CAPS: [&str; 3] = ["receipts", "fetches_receipts", "day_anchors"];

impl Resp {
    /// Says `caps` at `now`: as the list and, before v1 closes, as the booleans builds before it read.
    fn announce<'a>(&mut self, caps: impl Iterator<Item = &'a str>, now: i64) {
        self.caps = caps.map(String::from).collect();
        if now < islandmail_core::versions::v1_closes_ms() {
            (self.receipts, self.fetches_receipts, self.day_anchors) = (self.can("receipts", now), self.can("fetches_receipts", now), self.can("day_anchors", now));
        }
    }

    /// Whether the peer that sent this says it can do `cap`: in its list or, before v1 closes, its older boolean.
    fn can(&self, cap: &str, now: i64) -> bool {
        self.caps.iter().any(|c| c == cap) || now < islandmail_core::versions::v1_closes_ms() && match cap {
            "receipts" => self.receipts,
            "fetches_receipts" => self.fetches_receipts,
            "day_anchors" => self.day_anchors,
            _ => false,
        }
    }
}

/// Every `receipts` answer is this many bytes, held receipts or none, so its size shows nothing.
const RECEIPTS_ANSWER: usize = 4 << 10;

/// Keeps the held receipts that fit in RECEIPTS_ANSWER (the rest stay unacknowledged, for the next fetch) and pads.
fn pad_receipts(r: &mut Resp) -> Result<()> {
    r.pad = "0".into();
    while serde_json::to_vec(r)?.len() > RECEIPTS_ANSWER {
        anyhow::ensure!(r.held.pop().is_some(), "empty receipts answer over its size");
    }
    let len = serde_json::to_vec(r)?.len();
    r.pad = "0".repeat(1 + RECEIPTS_ANSWER - len);
    Ok(())
}

/// The stored envelopes among `ids`, in order, until `budget` bytes (at least one), and how many ids that covered.
fn get_within(node: &Node, ids: &[String], budget: usize) -> Result<(Vec<String>, usize)> {
    let mut out = Vec::new();
    let mut bytes = 0usize;
    let served = node.served();
    for (i, id) in ids.iter().enumerate() {
        if let Some(e) = node.store.served_envelopes(std::slice::from_ref(id), &served)?.pop() {
            if !out.is_empty() && bytes + e.len() > budget {
                return Ok((out, i));
            }
            bytes += e.len();
            out.push(e);
        }
    }
    Ok((out, ids.len()))
}

const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
/// A request gives up when the peer sends nothing for this long; a slow but moving transfer (a large attachment over
/// a thin link) continues.
const IDLE_TIMEOUT: Duration = Duration::from_secs(60);
/// Backstop for a whole sync session with one peer. Sessions run independently per peer, so a long one delays no other.
const SESSION_TIMEOUT: Duration = Duration::from_secs(3600);

async fn call(conn: &Connection, network: &str, req: &Req) -> Result<Resp> {
    let (mut send, mut recv) = tokio::time::timeout(IDLE_TIMEOUT, conn.open_bi()).await??;
    let request = serde_json::to_vec(&(network, req))?;
    tokio::time::timeout(IDLE_TIMEOUT, send.write_all(&request)).await??;
    send.finish()?;
    let mut bytes = Vec::new();
    while let Some(chunk) = tokio::time::timeout(IDLE_TIMEOUT, recv.read_chunk(1 << 20)).await?? {
        anyhow::ensure!(bytes.len() + chunk.len() <= MAX_RESP, "sync response over {MAX_RESP} bytes");
        bytes.extend_from_slice(&chunk);
    }
    Ok(serde_json::from_slice(&bytes)?)
}

/// Kept alive for the node's lifetime (dropping the router stops accepting).
#[allow(dead_code)]
pub struct Net {
    pub endpoint: Endpoint,
    pub router: Router,
    node: Arc<Node>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl Net {
    /// Close the endpoint and stop every background task, so nothing here holds the node or its store afterwards.
    pub async fn shutdown(self) -> Result<()> {
        // The dialer's endpoint holds the gate, which holds the node.
        self.node.dialer.lock().unwrap().take();
        self.router.shutdown().await?;
        self.tasks.iter().for_each(|t| t.abort());
        for t in self.tasks { let _ = t.await; }
        Ok(())
    }
}

/// The relays a node uses: its network's (trust file "relays"), then its own config "relay" ("n0" = iroh's public
/// relays, only when the host opts in).
pub fn relay_entries(list: &islandmail_core::MemberList, local: &[String]) -> Vec<String> {
    let mut all = list.relays.clone();
    all.extend(local.iter().filter(|r| !list.relays.contains(r)).cloned());
    all
}

/// Other member nodes, with their listed addresses added to the address book.
fn peers(node: &Node, lookup: &MemoryLookup, relays: &[RelayUrl]) -> Vec<EndpointId> {
    let me = node.seed.public();
    let members = node.members.read().unwrap().clone();
    members.nodes.iter().filter_map(|n| {
        let key = parse_key(&n.key).ok().filter(|k| *k != me)?;
        let id = EndpointId::from_bytes(&key).ok()?;
        lookup.set_endpoint_info(addr_of(id, &n.addrs, relays));
        Some(id)
    }).collect()
}

/// A node's dialing address: its listed socket addresses and the relays in use.
fn addr_of(id: EndpointId, addrs: &[String], relays: &[RelayUrl]) -> EndpointAddr {
    let mut a = EndpointAddr::new(id);
    for sa in addrs.iter().filter_map(|x| x.parse::<SocketAddr>().ok()) { a = a.with_ip_addr(sa); }
    for url in relays { a = a.with_relay_url(url.clone()); }
    a
}

/// Stores `env` from `source` unless it was refused and nothing changed since; remembers a refusal.
fn take(node: &Node, env: Envelope, source: &str) -> Option<Arc<crate::store::Row>> {
    let id = env.id.clone();
    if node.refused_now(&id) { return None; }
    node.ingest(env).unwrap_or_else(|e| { node.note_refused(&id, source, &e); None })
}

#[derive(Clone)]
struct Ctx {
    endpoint: Endpoint,
    node: Arc<Node>,
    lookup: MemoryLookup,
    /// The relays in use (the trust file's, then config "relay"), followed as the trust file changes.
    relays: Arc<std::sync::RwLock<RelayMap>>,
    /// Config "relay": this node's own additions ("n0" opts in to iroh's public relays).
    local_relay: Vec<String>,
    sender: GossipSender,
    gate: MemberGate,
}

impl Ctx {
    /// Follow the trust file's relays: the endpoint gains relays newly listed and drops ones no longer listed.
    async fn refresh_relays(&self) {
        let entries = relay_entries(&self.node.members.read().unwrap(), &self.local_relay);
        let want = match relay_mode(&entries) {
            Ok(mode) => mode.relay_map(),
            Err(e) => return tracing::warn!("relays {entries:?} refused: {e:#}"),
        };
        let have = self.relays.read().unwrap().clone();
        let (old, new) = (have.urls::<Vec<RelayUrl>>(), want.urls::<Vec<RelayUrl>>());
        if old.iter().all(|u| want.contains(u)) && new.iter().all(|u| have.contains(u)) {
            return;
        }
        for url in old.iter().filter(|u| !want.contains(u)) {
            self.endpoint.remove_relay(url).await;
        }
        for url in new.iter().filter(|u| !have.contains(u)) {
            if let Some(config) = want.get(url) {
                self.endpoint.insert_relay(url.clone(), config).await;
            }
        }
        tracing::info!("relays now {}", new.iter().map(|u| u.to_string()).collect::<Vec<_>>().join(", "));
        *self.relays.write().unwrap() = want;
    }


    async fn apply_trust(&self, trust: Resp, limit: usize) -> Result<()> {
        anyhow::ensure!(trust.certs.len() <= limit && trust.revocations.len() <= limit, "oversize certificate list");
        let node = self.node.clone();
        tokio::task::spawn_blocking(move || {
            for r in &trust.revocations {
                if let Err(e) = node.take_revocation(r) { tracing::debug!("sync: refused a revocation: {e:#}"); }
            }
            for c in &trust.certs {
                if let Err(e) = node.take_cert(c) { tracing::debug!("sync: refused a certificate: {e:#}"); }
            }
        }).await?;
        Ok(())
    }

    /// Pulls everything `peer` has that we lack. Returns how many envelopes were new here.
    async fn sync_with(&self, peer: EndpointId, blob_after: &mut String) -> Result<usize> {
        let node = &self.node;
        let conn = tokio::time::timeout(CONNECT_TIMEOUT, self.endpoint.connect(EndpointAddr::new(peer), SYNC_ALPN))
            .await.context("connect timed out")??;
        let network = node.members.read().unwrap().network.clone();
        let mut trust = call(&conn, &network, &Req::Certs).await?;
        let now = islandmail_core::now_millis();
        let day_anchors = trust.can("day_anchors", now);
        let (key, fetches_receipts) = (islandmail_core::keys::fmt_key(peer.as_bytes()), trust.can("fetches_receipts", now));
        let (kel_first, kel_more) = (std::mem::take(&mut trust.kel), trust.kel_more);
        if trust.can("receipts", now) {
            let (n, key, fetches) = (node.clone(), key.clone(), fetches_receipts);
            tokio::task::spawn_blocking(move || {
                if fetches { let _ = n.store.set_fetches_receipts(&key); }
                n.receipt_node(&key)
            }).await?;
        }
        if let Some(record) = &trust.encryption_key {
            // A stale announcement near a clock boundary must not interrupt mail or revocation sync.
            if let Err(e) = record.verify(peer.as_bytes(), &network, islandmail_core::now_millis())
                .and_then(|_| node.store.remember_encryption_key(record)) {
                tracing::warn!("refused encryption key from {}: {e:#}", peer.fmt_short());
            }
        }
        if let Some(record) = &trust.hybrid_key {
            if let Err(e) = record.verify(peer.as_bytes(), &network, islandmail_core::now_millis())
                .and_then(|_| node.store.remember_hybrid_key(record)) {
                tracing::warn!("refused hybrid encryption key from {}: {e:#}", peer.fmt_short());
            }
        }
        // Only records of identities this node may wrap to: a member node minting identities cannot fill the table.
        let known = node.known_identities();
        for record in trust.kems.iter().take(MAX_KEMS) {
            let hybrid = islandmail_core::keys::parse_key(&record.key).ok().and_then(|k| node.kel_view().hybrid_key(&k));
            let checked = record.verify(&node.members.read().unwrap(), hybrid.as_ref()).and_then(|(key, _, bound)| {
                anyhow::ensure!(known.contains(&key), "not an identity this node knows");
                node.store.put_identity_kem(record, bound)
            });
            if let Err(e) = checked {
                tracing::debug!("refused an ML-KEM key record from {}: {e:#}", peer.fmt_short());
            }
        }
        let member_nodes: std::collections::HashSet<_> = node.members.read().unwrap().node_keys().into_iter().collect();
        for record in trust.hybrid_keys.iter().take(MAX_HYBRID_KEYS) {
            let checked = islandmail_core::keys::parse_key(&record.node).and_then(|n| {
                anyhow::ensure!(member_nodes.contains(&n) && n != node.me(), "not another member node");
                record.verify(&n, &network, islandmail_core::now_millis())?;
                node.store.remember_hybrid_key(record)
            });
            if let Err(e) = checked {
                tracing::debug!("refused a relayed hybrid key record from {}: {e:#}", peer.fmt_short());
            }
        }
        if trust.more_trust {
            // Only a peer advertising a truncated list receives this request.
            let issuers = node.members.read().unwrap().node_keys();
            for key in issuers {
                let issuer = islandmail_core::keys::fmt_key(&key);
                let page = call(&conn, &network, &Req::CertsFor { issuer: issuer.clone() }).await?;
                anyhow::ensure!(!page.more_trust && page.certs.iter().all(|c| c.node == issuer)
                    && page.revocations.iter().all(|r| r.node == issuer), "invalid issuer trust response");
                self.apply_trust(page, crate::store::MAX_CERTS_PER_NODE as usize).await?;
            }
        } else {
            self.apply_trust(trust, crate::store::MAX_SYNC_CERTS).await?;
        }
        let began = islandmail_core::now_millis();
        // Key event logs before envelopes (mail from a rotated key needs the rotation), paged.
        let (mut kel, mut more) = (kel_first, kel_more);
        let mut pages = 0;
        loop {
            anyhow::ensure!(kel.len() <= crate::kel::SYNC_PAGE, "oversize key event log page");
            let n = node.clone();
            tokio::task::spawn_blocking(move || {
                let mut new = false;
                for raw in &kel {
                    match islandmail_core::b64u_decode(raw).ok_or_else(|| anyhow::anyhow!("not base64url")).and_then(|b| n.store_kel(&b, false)) {
                        Ok(taken) => new |= taken,
                        Err(e) => tracing::debug!("sync: refused a key event log object: {e:#}"),
                    }
                }
                if new {
                    n.refresh();
                    n.kel_duties();
                }
            }).await?;
            pages += 1;
            let Some(after) = more.filter(|_| pages < 64) else { break };
            let page = call(&conn, &network, &Req::Kel { after }).await?;
            (kel, more) = (page.kel, page.kel_more);
        }
        let theirs = call(&conn, &network, &Req::Days).await?.days;
        let n2 = node.clone();
        let mine = tokio::task::spawn_blocking(move || n2.store.served_day_hashes(&n2.served())).await??;
        let differ: Vec<String> = theirs.iter().filter(|(d, h)| mine.get(*d) != Some(*h)).map(|(d, _)| d.clone()).collect();
        if day_anchors {
            let now = islandmail_core::now_millis();
            let recent = (0..=islandmail_core::anchor::DAYS).map(|b| islandmail_core::anchor::day_of(now - b * 86_400_000));
            let mut days: Vec<String> = recent.chain(differ.iter().cloned()).collect();
            days.sort();
            days.dedup();
            self.take_anchors(&conn, &network, &days).await?;
            for day in &days {
                self.prove_day(&conn, &network, day, theirs.get(day)).await?;
            }
        }
        let mut added = 0;
        let source = format!("sync from {}", peer.fmt_short());
        for day in differ {
            let mut after = String::new();
            loop {
                let page = call(&conn, &network, &Req::Ids { day: day.clone(), after: after.clone() }).await?.ids;
                anyhow::ensure!(page.len() <= IDS_PER_GET, "oversize id page");
                let mut missing = Vec::new();
                for id in &page {
                    anyhow::ensure!(islandmail_core::envelope::is_id(id) && id > &after, "invalid peer id page");
                    after.clone_from(id);
                    if !node.store.has(id)? && !node.refused_now(id) {
                        missing.push(id.clone());
                    }
                }
                let mut rest = missing.as_slice();
                while !rest.is_empty() {
                    let resp = call(&conn, &network, &Req::Get { ids: rest.to_vec() }).await?;
                    let taken = resp.taken.context("missing envelope count")?;
                    anyhow::ensure!((1..=rest.len()).contains(&taken) && resp.envelopes.len() <= taken,
                                    "invalid envelope count");
                    for raw in resp.envelopes {
                        let env: Envelope = serde_json::from_str(&raw)?;
                        anyhow::ensure!(rest[..taken].contains(&env.id), "unsolicited envelope");
                        added += take(node, env, &source).is_some() as usize;
                    }
                    rest = &rest[taken..];
                }
                if page.len() < IDS_PER_GET {
                    break;
                }
            }
        }
        // Receipts last, once this exchange brought the certificates and mail they refer to. One fetch per sync, whether
        // or not anything is held, acknowledging the last: the exchange looks the same.
        if fetches_receipts && !node.opts.no_receipts {
            let ack = node.receipt_acks.lock().unwrap().remove(&key).unwrap_or_default();
            let mut held = call(&conn, &network, &Req::Receipts { ack }).await?.held;
            held.truncate(IDS_PER_GET);
            let (n, key) = (node.clone(), key.clone());
            let (key, ack) = tokio::task::spawn_blocking(move || { let a = n.take_receipts(&key, &held); (key, a) }).await?;
            node.receipt_acks.lock().unwrap().insert(key, ack);
        }
        // Attachments: blobs our envelopes name that we lack. The id is the hash, so any peer can supply a copy.
        loop {
            let pending = node.store.missing_blobs(blob_after, IDS_PER_GET)?;
            let last_page = pending.len() < IDS_PER_GET;
            for id in pending {
                // Remember the attempt even if this connection times out. Retry misses after wrapping around.
                blob_after.clone_from(&id);
                if node.refused_now(&id) { continue; }
                let full = crate::node::MAX_BLOB as f64;
                if let Err(e) = node.charge_blob(&id, full) {
                    node.note_refused(&id, &source, &e);
                    continue;
                }
                let Some(b64) = call(&conn, &network, &Req::Blob { id: id.clone() }).await?.blob else {
                    let _ = node.charge_blob(&id, -full);
                    continue;
                };
                let data = islandmail_core::b64u_decode(&b64)
                    .filter(|d| (40..=crate::node::MAX_BLOB).contains(&d.len()) && blake3::hash(d).to_hex().as_str() == id);
                let _ = node.charge_blob(&id, data.as_ref().map_or(0, Vec::len) as f64 - full);
                match data {
                    Some(data) => {
                        node.store.put_blob(&id, &data, islandmail_core::now_millis())?;
                        tracing::info!("blob {} ({} bytes) from {}", &id[..12], data.len(), peer.fmt_short());
                    }
                    None => tracing::warn!("blob {} from {} does not match its id", &id[..12], peer.fmt_short()),
                }
            }
            if last_page {
                blob_after.clear();
                break;
            }
        }
        conn.close(0u32.into(), b"done");
        node.synced.lock().unwrap().insert(*peer.as_bytes(), began);
        Ok(added)
    }

    /// The peer's anchors for `days` where its set differs from this node's (`anchor::digest`).
    async fn take_anchors(&self, conn: &Connection, network: &str, days: &[String]) -> Result<()> {
        let trusted: std::collections::HashSet<String> =
            self.node.members.read().unwrap().node_keys().iter().map(islandmail_core::keys::fmt_key).collect();
        for chunk in days.chunks(ANCHOR_DAYS_PER_REQ) {
            let (n2, c) = (self.node.clone(), chunk.to_vec());
            let mine = tokio::task::spawn_blocking(move || -> Result<Vec<(String, String)>> {
                c.into_iter().map(|d| Ok((d.clone(), islandmail_core::anchor::digest(&n2.store.anchors(&[d])?)))).collect()
            }).await??;
            // A peer whose trust file lists more nodes sends their anchors too: only this trust file's count, and an
            // answer over two per node and day is cut, not the session (it carries mail too).
            let mut anchors: Vec<_> = call(conn, network, &Req::Anchors { days: mine }).await?.anchors.into_iter()
                .filter(|a| trusted.contains(&a.node)).collect();
            let cap = chunk.len() * 2 * trusted.len();
            if anchors.len() > cap {
                tracing::warn!("a peer sent {} day anchors for {} days; taking {cap}", anchors.len(), chunk.len());
                anchors.truncate(cap);
            }
            let n2 = self.node.clone();
            tokio::task::spawn_blocking(move || for a in &anchors {
                if let Err(e) = n2.take_anchor(a, islandmail_core::now_millis()) { tracing::debug!("sync: refused a day anchor: {e:#}"); }
            }).await?;
        }
        Ok(())
    }

    /// For a fixed day whose set this node does not know: the peer's anchored id list, kept if it hashes to the fixed
    /// hash (`Node::take_proof`). Not asked of a peer that holds fewer ids for the day (`theirs`) than the set has.
    async fn prove_day(&self, conn: &Connection, network: &str, day: &str, theirs: Option<&String>) -> Result<()> {
        let count = |h: &str| h.split_once(':').and_then(|(n, _)| n.parse::<u64>().ok()).unwrap_or(0);
        let (n2, d) = (self.node.clone(), day.to_string());
        let fixed = tokio::task::spawn_blocking(move || -> Result<Option<String>> {
            Ok(if n2.needs_proof(&d)? { n2.fixed_day(&d)?.map(|f| f.hash) } else { None })
        }).await??;
        let Some(fixed) = fixed.filter(|f| theirs.is_some_and(|t| count(t) >= count(f))) else { return Ok(()) };
        let mut ids: Vec<String> = Vec::new();
        loop {
            let after = ids.last().cloned().unwrap_or_default();
            let page = call(conn, network, &Req::DayIds { day: day.to_string(), after: after.clone() }).await?.ids;
            anyhow::ensure!(page.len() <= IDS_PER_GET && ids.len() + page.len() <= count(&fixed) as usize, "oversize id page");
            let last = page.len() < IDS_PER_GET;
            for id in page {
                anyhow::ensure!(islandmail_core::envelope::is_id(&id) && id > *ids.last().unwrap_or(&after), "invalid peer id page");
                ids.push(id);
            }
            if last {
                let (n2, d) = (self.node.clone(), day.to_string());
                tokio::task::spawn_blocking(move || n2.take_proof(&d, ids)).await??;
                return Ok(());
            }
        }
    }
}

pub const TRUST_POLL: Duration = Duration::from_secs(1);

/// Re-reads the trust file every TRUST_POLL and adopts a change (Node::reload_members wakes open sessions);
/// `adopted` runs after each adopted change.
pub async fn watch_trust_file(cfg: Config, node: Arc<Node>, adopted: impl Fn()) {
    let mut last: Option<Vec<u8>> = None;
    let mut refused = false;
    let mut tick = tokio::time::interval(TRUST_POLL);
    loop {
        tick.tick().await;
        let raw = match std::fs::read(&cfg.members_file) {
            Ok(raw) => raw,
            Err(e) => {
                tracing::warn!("reading {}: {e}", cfg.members_file.display());
                continue;
            }
        };
        if last.as_ref() == Some(&raw) {
            continue;
        }
        if let Err(e) = crate::private_fs::check_writers(&cfg.members_file) {
            if !refused {
                tracing::warn!("local trust file refused, keeping the list in use: {e:#}");
                refused = true;
            }
            continue;
        }
        refused = false;
        match Config::parse_members(&raw).and_then(|list| node.reload_members(&list)) {
            Ok(true) => {
                // Held identities newly inside this node's names get their certificates now.
                node.certify_identities();
                adopted()
            }
            Ok(false) => {}
            Err(e) => {
                tracing::warn!("local trust file refused: {e:#}");
                // A temporary database failure can clear while the file stays the same.
                if e.downcast_ref::<rusqlite::Error>().is_some() { continue; }
            }
        }
        last = Some(raw);
    }
}

/// A gossiped certificate ({"cert": …}), revocation ({"revocation": …}) or key event log object ({"kel": base64url});
/// None for anything else (an envelope). Older nodes parse with unknown fields denied, so a {"kel": …} message is
/// not an envelope to them either, and is dropped.
pub(crate) fn trust_message(node: &Node, raw: &[u8]) -> Option<Result<bool>> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Msg { cert: Option<islandmail_core::Cert>, revocation: Option<islandmail_core::Revocation>, kel: Option<String> }
    let m: Msg = serde_json::from_slice(raw).ok()?;
    match (m.cert, m.revocation, m.kel) {
        (Some(c), None, None) => Some(node.take_cert(&c)),
        (None, Some(r), None) => Some(node.take_revocation(&r)),
        (None, None, Some(k)) => Some(islandmail_core::b64u_decode(&k).ok_or_else(|| anyhow::anyhow!("not base64url"))
            .and_then(|b| node.take_kel(&b, false))),
        _ => None,
    }
}

fn relay_mode(entries: &[String]) -> Result<RelayMode> {
    if entries.is_empty() { return Ok(RelayMode::Disabled); }
    if entries == ["n0"] { return Ok(RelayMode::Default); }
    let map = RelayMap::empty();
    for entry in entries {
        if entry == "n0" {
            map.extend(&RelayMode::Default.relay_map());
        } else {
            let url: RelayUrl = entry.parse().context("invalid relay URL")?;
            anyhow::ensure!(matches!(url.scheme(), "http" | "https") && url.host().is_some()
                && url.username().is_empty() && url.password().is_none()
                && url.path() == "/" && url.query().is_none() && url.fragment().is_none(),
                "relay must be n0 or an HTTP(S) origin without credentials");
            map.insert(url.clone(), Arc::new(url.into()));
        }
    }
    Ok(RelayMode::Custom(map))
}

/// Moves to the current epoch's encryption keys. Seeds past retention are deleted only after the node has kept,
/// under its store key, the content key of every stored envelope they open (an error keeps them for the next try).
fn rotate(node: &Node, keys: &crate::encryption_keys::EncryptionKeys, network: &str, now: i64) -> Result<()> {
    let retiring = keys.retiring(now)?;
    if !retiring.is_empty() {
        let n = node.rekey_before_retire(&retiring).context("keeping content keys before deleting old encryption keys")?;
        if n > 0 {
            tracing::info!("kept the content keys of {n} envelopes before deleting their epoch keys");
        }
    }
    let (classical, hybrid) = keys.rotate(&node.seed, network, now)?;
    *node.encryption_key.write().unwrap() = Some(classical);
    *node.hybrid_key.write().unwrap() = Some(hybrid);
    *node.epoch_keys.write().unwrap() = keys.retained()?;
    Ok(())
}

pub async fn start(cfg: &Config, node: Arc<Node>, outbound: mpsc::Receiver<Envelope>) -> Result<Net> {
    let builder = endpoint_builder(cfg.pq_only())
        .bind_addr(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, cfg.iroh_port))?;
    start_with(builder, cfg, node, outbound).await
}

async fn start_with(builder: iroh::endpoint::Builder, cfg: &Config, node: Arc<Node>, mut outbound: mpsc::Receiver<Envelope>) -> Result<Net> {
    let keys = crate::encryption_keys::EncryptionKeys::new(&cfg.data_dir)?;
    let network = node.members.read().unwrap().network.clone();
    rotate(&node, &keys, &network, islandmail_core::now_millis())?;
    let gate = MemberGate { node: node.clone(), open: Default::default(), refused: Default::default() };
    let lookup = MemoryLookup::new();
    let mode = relay_mode(&relay_entries(&node.members.read().unwrap(), &cfg.relay))?;
    let relay_map = mode.relay_map();
    let relays = relay_map.urls::<Vec<_>>();
    // A custom map even when empty, so relays the trust file lists later can be added to the running endpoint.
    let mode = match mode { RelayMode::Disabled => RelayMode::Custom(RelayMap::empty()), m => m };
    let endpoint = builder
        .relay_mode(mode)
        .secret_key(SecretKey::from_bytes(node.seed.bytes()))
        .hooks(gate.clone())
        .bind()
        .await?;
    tracing::info!("iroh endpoint {} bound", endpoint.id());

    let membership = HyparviewConfig { active_view_capacity: ACTIVE_VIEW, passive_view_capacity: PASSIVE_VIEW, ..Default::default() };
    let gossip = Gossip::builder().max_message_size(MAX_GOSSIP).membership_config(membership).spawn(endpoint.clone());
    // Gossip installs a lookup that accepts relay hints from other peers. Keep dialing under local policy.
    let services = endpoint.address_lookup()?;
    services.clear();
    services.add(lookup.clone());
    let router = Router::builder(endpoint.clone()).accept(GOSSIP_ALPN, gossip.clone())
        .accept(SYNC_ALPN, SyncProto { node: node.clone() })
        .accept(JOIN_ALPN, JoinProto::new(node.clone()))
        .spawn();
    *node.dialer.lock().unwrap() = Some(Dialer { endpoint: endpoint.clone(), lookup: lookup.clone(), relays: relays.clone() });

    let topic = TopicId::from_bytes(node.members.read().unwrap().topic());
    let first = peers(&node, &lookup, &relays);
    let (sender, mut receiver) = gossip.subscribe(topic, first).await?.split();
    let ctx = Ctx { endpoint: endpoint.clone(), node: node.clone(), lookup, relays: Arc::new(std::sync::RwLock::new(relay_map)),
                    local_relay: cfg.relay.clone(), sender, gate };

    // Background tasks; Net::shutdown stops them so none keeps the node (and its open store) alive.
    let mut tasks = Vec::new();

    // Gossip delivers envelopes between periodic syncs.
    let c = ctx.clone();
    tasks.push(tokio::spawn(async move {
        while let Some(ev) = receiver.next().await {
            match ev {
                Ok(Event::Received(msg)) => {
                    if let Some(r) = trust_message(&c.node, &msg.content) {
                        match r {
                            Ok(true) => tracing::info!("gossip: new certificate, revocation or key event"),
                            Ok(false) => {}
                            Err(e) => tracing::warn!("gossip: refused a certificate, revocation or key event: {e:#}"),
                        }
                        continue;
                    }
                    let env = match serde_json::from_slice::<Envelope>(&msg.content) {
                        Ok(env) => env,
                        Err(e) => { tracing::debug!("gossip: not an envelope: {e}"); continue; }
                    };
                    if let Some(r) = take(&c.node, env, "gossip") {
                        tracing::info!("gossip: stored #{} {}", r.id, &r.env_id[..12]);
                    }
                }
                Ok(Event::NeighborUp(peer)) => tracing::debug!("gossip neighbor up {}", peer.fmt_short()),
                Ok(Event::NeighborDown(peer)) => tracing::debug!("gossip neighbor down {}", peer.fmt_short()),
                Ok(Event::Lagged) => tracing::debug!("gossip receiver lagged; anti-entropy fills the gap"),
                Ok(_) => {}
                Err(e) => {
                    tracing::warn!("gossip receive error: {e}");
                    break;
                }
            }
        }
    }));

    // Gossip out: every envelope this node writes, and the certificates and revocations it signs.
    let c = ctx.clone();
    let mut trust_out = node.trust_out.subscribe();
    tasks.push(tokio::spawn(async move {
        loop {
            let bytes = tokio::select! {
                env = outbound.recv() => match env.map(|e| serde_json::to_vec(&e)) {
                    None => break,
                    Some(Ok(b)) if b.len() <= MAX_GOSSIP => b,
                    Some(_) => continue, // anti-entropy carries it
                },
                msg = trust_out.recv() => match msg {
                    Ok(m) => m.into_bytes(),
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(broadcast::error::RecvError::Closed) => break,
                },
            };
            if let Err(e) = c.sender.broadcast(Bytes::from(bytes)).await {
                tracing::debug!("gossip broadcast failed (anti-entropy carries it): {e}");
            }
        }
    }));

    // The local trust file, on its own timer: a slow or offline peer never delays a change (a removed agent or
    // node), and open sessions and connections are cut off as soon as it is adopted.
    let gate = ctx.gate.clone();
    let woken = node.clone();
    tasks.push(tokio::spawn(watch_trust_file(cfg.clone(), node.clone(), move || {
        gate.close_removed();
        woken.resync.notify_one();
    })));

    // Room adds for joins with invites from held identities (invite.rs), once the joined agents' keys are here.
    let held = node.clone();
    tasks.push(tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(2)).await;
            let n = held.clone();
            let _ = tokio::task::spawn_blocking(move || crate::invite::complete_held(&n)).await;
        }
    }));

    // Mail for other hosts is kept relay_days, then dropped (first pass a minute after start, then hourly).
    let pruning = node.clone();
    tasks.push(tokio::spawn(async move {
        let mut wait = Duration::from_secs(60);
        loop {
            tokio::time::sleep(wait).await;
            wait = Duration::from_secs(3600);
            let n = pruning.clone();
            match tokio::task::spawn_blocking(move || n.prune_relayed()).await {
                Ok(Err(e)) => tracing::error!("dropping old sealed envelopes: {e:#}"),
                Err(e) => tracing::error!("dropping old sealed envelopes: {e}"),
                Ok(Ok(_)) => {}
            }
        }
    }));

    // Day anchors: each settled day, once, after a sync that began after it settled (docs/day-anchors.md).
    let anchoring = node.clone();
    tasks.push(tokio::spawn(async move {
        let mut wait = Duration::from_secs(10);
        loop {
            tokio::time::sleep(wait).await;
            wait = Duration::from_secs(60);
            let n = anchoring.clone();
            match tokio::task::spawn_blocking(move || n.sign_anchors(islandmail_core::now_millis())).await {
                Ok(Ok(signed)) => signed.iter().for_each(|a| tracing::info!("anchored day {} ({})", a.day, a.hash)),
                Ok(Err(e)) => tracing::error!("signing day anchors: {e:#}"),
                Err(e) => tracing::error!("signing day anchors: {e}"),
            }
        }
    }));

    let rotating = node.clone();
    tasks.push(tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(30)).await;
            let now = islandmail_core::now_millis();
            let epoch = now.div_euclid(islandmail_core::node_key::ROTATION_MS);
            if rotating.encryption_key.read().unwrap().as_ref().is_some_and(|k| k.epoch == epoch) { continue; }
            if let Err(e) = rotate(&rotating, &keys, &network, now) {
                tracing::error!("rotating node encryption key: {e:#}");
            }
        }
    }));

    // Every sync_secs: anti-entropy with every member node, and re-join the topic so a restarted or new peer is
    // found again.
    let c = ctx.clone();
    let every = Duration::from_secs(cfg.sync_secs.max(1));
    tasks.push(tokio::spawn(async move {
        // One session per peer at a time, each on its own: an unreachable or slow peer (a large attachment over a thin
        // link) never delays the others. The JoinSet ends every session when this task stops.
        let mut blob_cursors = BTreeMap::<EndpointId, String>::new();
        let mut running = tokio::task::JoinSet::new();
        let mut busy = std::collections::BTreeSet::<EndpointId>::new();
        loop {
            while let Some(done) = running.try_join_next() {
                if let Ok((peer, after)) = done {
                    busy.remove(&peer);
                    blob_cursors.insert(peer, after);
                }
            }
            c.refresh_relays().await;
            let peers = peers(&c.node, &c.lookup, &c.relays.read().unwrap().urls::<Vec<_>>());
            for &peer in &peers {
                if !busy.insert(peer) { continue; }
                let c = c.clone();
                let mut after = blob_cursors.remove(&peer).unwrap_or_default();
                running.spawn(async move {
                    match tokio::time::timeout(SESSION_TIMEOUT, c.sync_with(peer, &mut after)).await {
                        Ok(Ok(k)) if k > 0 => tracing::info!("periodic sync with {}: {k} new", peer.fmt_short()),
                        Ok(Ok(_)) => {}
                        Ok(Err(e)) => tracing::debug!("periodic sync with {} failed: {e:#}", peer.fmt_short()),
                        Err(_) => tracing::debug!("periodic sync with {} timed out", peer.fmt_short()),
                    }
                    (peer, after)
                });
            }
            let _ = c.sender.join_peers(peers).await;
            tokio::select! {
                _ = tokio::time::sleep(every) => {}
                _ = c.node.resync.notified() => {}
            }
        }
    }));

    Ok(Net { endpoint, router, tasks, node: node.clone() })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node::{Node, Opts};
    use crate::store::Store;
    use islandmail_core::envelope::Draft;
    use islandmail_core::keys::{fmt_key, Seed};
    use islandmail_core::{Attest, Body, Mode, NodeEntry, Verified};

    /// Capabilities travel as one list; a peer of a build before it, which sends booleans, is read the same, and is
    /// sent them; a name this build does not know is ignored, and a node with receipts off claims no receipt one.
    #[test]
    fn caps_are_one_list_and_older_peers_booleans_count_until_v1_closes() {
        let (before, after) = (islandmail_core::versions::v1_closes_ms() - 1, islandmail_core::versions::v1_closes_ms());
        let wire = |r: &Resp| serde_json::to_value(r).unwrap();
        let mut r = Resp::default();
        r.announce(CAPS.into_iter(), before);
        let w = wire(&r);
        assert_eq!(w["caps"], serde_json::json!(CAPS));
        assert_eq!((w["receipts"].clone(), w["fetches_receipts"].clone(), w["day_anchors"].clone()), (true.into(), true.into(), true.into()));
        let older: Resp = serde_json::from_value(serde_json::json!({"receipts": true, "day_anchors": true})).unwrap();
        assert!(older.can("receipts", before) && older.can("day_anchors", before) && !older.can("fetches_receipts", before));
        let newer: Resp = serde_json::from_value(serde_json::json!({"caps": ["fetches_receipts", "time_travel"]})).unwrap();
        assert!(newer.can("fetches_receipts", before) && !newer.can("receipts", before) && !newer.can("time_travel_off", before));
        let mut quiet = Resp::default();
        quiet.announce(CAPS.iter().filter(|c| !c.contains("receipts")).copied(), before);
        assert!(!quiet.can("receipts", before) && !quiet.can("fetches_receipts", before) && quiet.can("day_anchors", before));
        assert!(wire(&quiet).get("receipts").is_none(), "an older peer reads it as a node that sends none");
        // From v1 closing: the list alone, both ways; an older build's booleans count for nothing.
        let mut r = Resp::default();
        r.announce(CAPS.into_iter(), after);
        let w = wire(&r);
        assert!(w["caps"] == serde_json::json!(CAPS) && w.get("receipts").is_none() && w.get("day_anchors").is_none());
        assert!(CAPS.iter().all(|c| r.can(c, after) && !older.can(c, after)));
    }

    #[tokio::test]
    async fn join_connections_beyond_the_cap_are_closed_at_once() -> Result<()> {
        let dir = std::env::temp_dir().join(format!("islandmail-join-cap-{}", islandmail_core::b64u(&islandmail_core::random_bytes::<9>())));
        std::fs::create_dir(&dir)?;
        let key = Seed::generate();
        let list = islandmail_core::MemberList { network_bound_only: false,
            v: 1, network: islandmail_core::b64u(&islandmail_core::random_bytes::<32>()), seq: 1, members: vec![], relays: Default::default(),
            nodes: vec![NodeEntry { name: "n0".into(), key: fmt_key(&key.public()), addrs: vec![], names: vec![] }],
        };
        let (tx, _rx) = mpsc::channel(4);
        let node = Arc::new(Node::new(Store::open(&dir.join("n.sqlite"))?, list, key.clone(), Opts::default(), tx));
        let local = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0);
        let ep = endpoint_builder(false).bind_addr(local)?.relay_mode(RelayMode::Disabled)
            .secret_key(SecretKey::from_bytes(key.bytes())).bind().await?;
        let router = Router::builder(ep.clone()).accept(JOIN_ALPN, JoinProto::new(node.clone())).spawn();
        let addr = EndpointAddr::new(ep.id()).with_ip_addr(ep.bound_sockets()[0]);
        let outsider = endpoint_builder(false).bind_addr(local)?.relay_mode(RelayMode::Disabled).bind().await?;
        // Any key may open join connections (keys are free); each sends one byte of a request and then nothing.
        let extra = 8;
        let mut held = Vec::new();
        for _ in 0..MAX_JOINS + extra {
            let conn = outsider.connect(addr.clone(), JOIN_ALPN).await?;
            // A connection the node already closed fails here; it still counts below.
            let stream = match conn.open_bi().await {
                Ok((mut send, recv)) => send.write_all(b"i").await.ok().map(|_| (send, recv)),
                Err(_) => None,
            };
            held.push((conn, stream));
        }
        // The node keeps at most MAX_JOINS of them waiting; the rest close at once, not after the 10 s request timeout.
        let closed = tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                let n = held.iter().filter(|(c, _)| c.close_reason().is_some()).count();
                if n >= extra { break n; }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }).await;
        assert!(closed.is_ok(), "{} slow join connections were all kept open", MAX_JOINS + extra);
        drop(held);
        outsider.close().await;
        router.shutdown().await?;
        drop(node);
        std::fs::remove_dir_all(dir)?;
        Ok(())
    }

    /// Two nodes' endpoints negotiate X25519MLKEM768, seen from both ends. A classical-only peer (an older node: ring,
    /// no ML-KEM) is accepted by default whichever side dials (a network upgrades one node at a time), and refused
    /// with a reason that says to upgrade by a strict (pq_transport_only) node.
    #[tokio::test]
    async fn peers_use_post_quantum_tls_and_strict_nodes_refuse_classical_peers() -> Result<()> {
        use rustls::crypto::aws_lc_rs::{default_provider, kx_group};
        const ALPN: &[u8] = b"islandmail/test-pq";
        #[derive(Debug, Clone)]
        struct Seen(mpsc::Sender<Option<rustls::NamedGroup>>);
        impl ProtocolHandler for Seen {
            async fn accept(&self, conn: Connection) -> Result<(), AcceptError> {
                let _ = self.0.send(key_exchange(&conn)).await;
                conn.closed().await;
                Ok(())
            }
        }
        let provider = crypto_provider();
        assert_eq!(provider.kx_groups[0].name(), PEER_KEY_EXCHANGE, "the hybrid group is offered first");
        assert!(provider.kx_groups.iter().all(|g| g.name() != rustls::NamedGroup::MLKEM768), "never ML-KEM alone");

        let local = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0);
        let bind = |b: iroh::endpoint::Builder| async move {
            b.bind_addr(local)?.relay_mode(RelayMode::Disabled).bind().await.map_err(anyhow::Error::from)
        };
        let (tx, mut rx) = mpsc::channel(4);
        let server = bind(endpoint_builder(true)).await?;
        let router = Router::builder(server.clone()).accept(ALPN, Seen(tx)).spawn();
        let addr = EndpointAddr::new(server.id()).with_ip_addr(server.bound_sockets()[0]);

        let client = bind(endpoint_builder(true)).await?;
        let conn = client.connect(addr.clone(), ALPN).await?;
        assert_eq!(key_exchange(&conn), Some(rustls::NamedGroup::X25519MLKEM768), "dialer side");
        let at_server = tokio::time::timeout(Duration::from_secs(10), rx.recv()).await?.context("server saw no connection")?;
        assert_eq!(at_server, Some(rustls::NamedGroup::X25519MLKEM768), "accepting side");
        conn.close(0u32.into(), b"done");

        // An older node: the same TLS stack but classical key exchange only.
        let classical = Arc::new(rustls::crypto::CryptoProvider { kx_groups: vec![kx_group::X25519], ..default_provider() });
        let old = bind(Endpoint::builder(presets::Minimal).crypto_provider(classical)).await?;
        let refused = tokio::time::timeout(Duration::from_secs(10), async {
            match old.connect(addr.clone(), ALPN).await {
                Ok(c) => c.closed().await.to_string(),
                Err(e) => format!("{e:#}"),
            }
        }).await?;
        assert!(refused.contains("post-quantum TLS key exchange (X25519MLKEM768) required"), "{refused}");
        assert!(rx.try_recv().is_err(), "the classical connection never reached a protocol handler");

        // A new node dialing an old one refuses the classical session too.
        let (old_tx, _old_rx) = mpsc::channel(4);
        let old_router = Router::builder(old.clone()).accept(ALPN, Seen(old_tx)).spawn();
        let old_addr = EndpointAddr::new(old.id()).with_ip_addr(old.bound_sockets()[0]);
        let dial = tokio::time::timeout(Duration::from_secs(10), client.connect(old_addr, ALPN)).await?;
        assert!(dial.is_err(), "a classical session was accepted by the new node");

        // The default (not strict) accepts the older node both ways, over classical key exchange.
        let (lax_tx, mut lax_rx) = mpsc::channel(4);
        let lax = bind(endpoint_builder(false)).await?;
        let lax_router = Router::builder(lax.clone()).accept(ALPN, Seen(lax_tx)).spawn();
        let lax_addr = EndpointAddr::new(lax.id()).with_ip_addr(lax.bound_sockets()[0]);
        let in_conn = tokio::time::timeout(Duration::from_secs(10), old.connect(lax_addr, ALPN)).await??;
        assert_eq!(key_exchange(&in_conn), Some(rustls::NamedGroup::X25519), "older node dialing");
        let seen = tokio::time::timeout(Duration::from_secs(10), lax_rx.recv()).await?.context("lax node saw nothing")?;
        assert_eq!(seen, Some(rustls::NamedGroup::X25519), "accepted by the default node");
        let old_addr = EndpointAddr::new(old.id()).with_ip_addr(old.bound_sockets()[0]);
        let out_conn = tokio::time::timeout(Duration::from_secs(10), lax.connect(old_addr, ALPN)).await??;
        assert_eq!(key_exchange(&out_conn), Some(rustls::NamedGroup::X25519), "dialing the older node");
        in_conn.close(0u32.into(), b"done");
        out_conn.close(0u32.into(), b"done");

        client.close().await;
        lax_router.shutdown().await?;
        old_router.shutdown().await?;
        router.shutdown().await?;
        Ok(())
    }

    #[test]
    fn relay_selection_is_opt_in() {
        assert_eq!(relay_mode(&[]).unwrap(), RelayMode::Disabled);
        assert_eq!(relay_mode(&["n0".into()]).unwrap(), RelayMode::Default);
        let custom = "https://relay.example.org";
        let url = custom.parse::<RelayUrl>().unwrap();
        let only = relay_mode(&[custom.into()]).unwrap().relay_map();
        assert_eq!(only.urls::<Vec<_>>(), vec![url.clone()]);
        let mixed = relay_mode(&["n0".into(), custom.into()]).unwrap().relay_map();
        assert!(mixed.contains(&url));
        assert_eq!(mixed.len(), RelayMode::Default.relay_map().len() + 1);
        for bad in ["", "garbage", "file:///tmp", "https://user:pass@relay.test", "https://relay.test/?secret"] {
            assert!(relay_mode(&[bad.into()]).is_err());
        }
        // The network's relays come first; a node's config adds its own (n0 only when it opts in).
        let me = Seed::generate();
        let list = islandmail_core::MemberList { network_bound_only: false, v: 1, network: islandmail_core::b64u(&[1u8; 32]), seq: 1, members: vec![],
            nodes: vec![NodeEntry { name: "n".into(), key: fmt_key(&me.public()), addrs: vec![], names: vec![] }],
            relays: vec![custom.into()] };
        assert_eq!(relay_entries(&list, &[]), vec![custom.to_string()]);
        assert_eq!(relay_entries(&list, &["n0".into(), custom.into()]), vec![custom.to_string(), "n0".into()]);

    }

    #[tokio::test]
    async fn pinned_nodes_sync_over_a_relay_without_udp() -> Result<()> {
        use iroh_relay::server::{RelayConfig, Server, ServerConfig};
        let mut server = ServerConfig::default();
        server.relay = Some(RelayConfig::new((Ipv4Addr::LOCALHOST, 0)));
        let relay = Server::spawn(server).await?;
        let url = format!("http://{}", relay.http_addr().unwrap());
        let dir = std::env::temp_dir().join(format!("islandmail-node-relay-{}", islandmail_core::b64u(&islandmail_core::random_bytes::<9>())));
        std::fs::create_dir(&dir)?;
        let file = dir.join("members.json");
        let keys = [Seed::generate(), Seed::generate()];
        let agents = [Seed::generate(), Seed::generate()];
        let network = islandmail_core::b64u(&islandmail_core::random_bytes::<32>());
        let list = islandmail_core::MemberList { network_bound_only: false,
            v: 1, network: network.clone(), seq: 1,
            members: vec![islandmail_core::Member { name: "a1".into(), sub: "agent:a1".into(), key: fmt_key(&agents[1].public()), aid: None, kel_sn: None }],
            nodes: keys.iter().enumerate().map(|(i, key)| NodeEntry {
                name: format!("n{i}"), key: fmt_key(&key.public()), addrs: vec![], names: vec![format!("a{i}")]
            }).collect(),
            relays: vec![],
        };
        // The relay is the network's, in the trust file, not in either node's config. Node 0 starts with it; node 1
        // starts without and picks it up when its trust file gains it.
        let with_relay = islandmail_core::MemberList { seq: 2, relays: vec![url.clone()], ..list.clone() };
        std::fs::write(&file, serde_json::to_vec(&list)?)?;
        let mut cfg: Config = serde_json::from_value(serde_json::json!({
            "data_dir": dir, "members_file": file, "node_key_file": "unused", "sync_secs": 1
        }))?;
        let mut hosts = Vec::new();
        for (i, key) in keys.into_iter().enumerate() {
            cfg.data_dir = dir.join(format!("node-{i}"));
            let (tx, rx) = mpsc::channel(4);
            // Node 0 writes envelope v2 only (no v1 fallback); node 1 has the default fallback.
            let opts = Opts { identities: std::sync::RwLock::new(vec![(format!("a{i}"), agents[i].clone())]),
                              envelope_v2_only: i == 0, ..Opts::default() };
            let start = if i == 0 { with_relay.clone() } else { list.clone() };
            let node = Arc::new(Node::new(Store::open(&dir.join(format!("{i}.sqlite")))?, start, key, opts, tx));
            node.certify_identities();
            let net = start_with(endpoint_builder(false).clear_ip_transports(), &cfg, node.clone(), rx).await?;
            hosts.push((node, net));
        }
        std::fs::write(&file, serde_json::to_vec(&with_relay)?)?;
        let (sender, _) = &hosts[0];
        let tok = islandmail_core::agent_token::mint(&agents[0], None, "a0", "agent:a0", &sender.seed.public(), islandmail_core::now_millis(), 60);
        let who = sender.verify(&tok).map_err(|e| anyhow::anyhow!(e.message))?;
        // A v2-only writer holds mail until it has every reader's ML-KEM key (node 1's, from a sync).
        let mail = tokio::time::timeout(Duration::from_secs(30), async {
            loop {
                match sender.post(&who, &serde_json::json!({"to": "all", "mode": "members", "text": "relay delivery"})) {
                    Ok(p) => break anyhow::Ok(p),
                    Err(e) if e.status == 503 && e.message.contains("ML-KEM") => tokio::time::sleep(Duration::from_millis(100)).await,
                    Err(e) => anyhow::bail!(e.message),
                }
            }
        }).await.context("node 1's ML-KEM keys never reached node 0")??;
        let sent: Envelope = serde_json::from_str(&sender.store.envelopes(std::slice::from_ref(&mail.row.env_id))?[0])?;
        assert_eq!(sent.v, islandmail_core::envelope::V2);
        assert!(sent.open_for([&hosts[1].0.seed])?.is_none(), "wrapped to node 1's hybrid epoch key, not its identity");
        tokio::time::timeout(Duration::from_secs(30), async {
            while !hosts[1].0.store.has(&mail.row.env_id)? {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            anyhow::Ok(())
        }).await.context("the mail did not cross the relay")??;
        let (reader, net) = &hosts[1];
        let tok = islandmail_core::agent_token::mint(&agents[1], None, "a1", "agent:a1", &reader.seed.public(), islandmail_core::now_millis(), 60);
        let who = reader.verify(&tok).map_err(|e| anyhow::anyhow!(e.message))?;
        assert_eq!(reader.store.get(1, &who)?.unwrap().text.as_deref(), Some("relay delivery"));
        // The default node answers in v2 too: node 0's ML-KEM keys reached it.
        let answer = reader.post(&who, &serde_json::json!({"to": "all", "mode": "members", "text": "classical answer"}))
            .map_err(|e| anyhow::anyhow!(e.message))?;
        let back: Envelope = serde_json::from_str(&reader.store.envelopes(std::slice::from_ref(&answer.row.env_id))?[0])?;
        assert_eq!(back.v, islandmail_core::envelope::V2);
        let a0 = sender.verify(&islandmail_core::agent_token::mint(&agents[0], None, "a0", "agent:a0", &sender.seed.public(),
                                                                    islandmail_core::now_millis(), 60))
            .map_err(|e| anyhow::anyhow!(e.message))?;
        let got = tokio::time::timeout(Duration::from_secs(30), async {
            loop {
                if let Some(row) = sender.store.by_env(&answer.row.env_id, &a0)? { break anyhow::Ok(row) }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }).await.context("the v1 answer did not reach the v2 writer")??;
        assert_eq!(got.text.as_deref(), Some("classical answer"));
        // Peers reach each other at the trust file's relay URL, so nothing here waits for iroh to pick a home relay:
        // that needs a net report whose one HTTP latency probe (3 s budget) answered, and a miss is retried only 20-26 s later.
        let remote = &net.endpoint;
        assert!(remote.addr().ip_addrs().next().is_none());
        let at_relay = EndpointAddr::new(remote.id()).with_relay_url(url.parse()?);
        let peer = hosts[0].1.endpoint.connect(remote.id(), SYNC_ALPN).await?;
        let reply = call(&peer, &network, &Req::Certs).await?;
        let record = reply.encryption_key.context("peer did not publish an encryption key")?;
        record.verify(remote.id().as_bytes(), &network, islandmail_core::now_millis())?;
        let hybrid = reply.hybrid_key.context("peer did not publish a hybrid encryption key")?;
        let target = hybrid.verify(remote.id().as_bytes(), &network, islandmail_core::now_millis())?;
        assert_eq!(islandmail_core::b64u(&target.x), record.x25519, "the same epoch X25519 key in both records");
        let published: Vec<_> = reply.kems.iter().map(|r| r.verify(&hosts[0].1.node.members.read().unwrap(), None).map(|(k, ..)| k)).collect::<Result<_>>()?;
        assert!(published.contains(&reader.seed.public()) && published.contains(&agents[1].public()));
        let certs = reply.certs;
        assert!(certs.iter().any(|c| c.name == "a1"));
        let issuer = fmt_key(&reader.seed.public());
        let page = call(&peer, &network, &Req::CertsFor { issuer: issuer.clone() }).await?;
        assert!(!page.more_trust && page.certs.len() == 1 && page.certs[0].node == issuer);

        let outsider = endpoint_builder(false).clear_ip_transports()
            .relay_mode(relay_mode(std::slice::from_ref(&url))?).bind().await?;
        let attempt = tokio::time::timeout(Duration::from_secs(10), async {
            let conn = outsider.connect(at_relay, SYNC_ALPN).await?;
            call(&conn, &network, &Req::Days).await
        }).await.context("the outsider's dial was neither answered nor refused")?;
        let refused = format!("{:#}", attempt.err().context("an unpinned node got a sync response through the relay")?);
        assert!(refused.contains("not a member node"), "{refused}");
        outsider.close().await;
        drop(peer);
        // Windows cannot delete open files: release every node (and its store) before removing the directory.
        for (node, net) in hosts {
            net.shutdown().await?;
            let node = tokio::time::timeout(Duration::from_secs(10), async {
                let mut node = node;
                loop {
                    match Arc::try_unwrap(node) {
                        Ok(node) => break node,
                        Err(still) => { node = still; tokio::time::sleep(Duration::from_millis(50)).await; }
                    }
                }
            }).await.context("a background task still holds the node after shutdown")?;
            drop(node);
        }
        std::fs::remove_dir_all(dir)?;
        Ok(())
    }

    #[test]
    fn get_answers_stay_within_the_byte_budget() {
        let me = Seed::generate();
        let list = islandmail_core::MemberList { network_bound_only: false,
            v: 1,
            network: islandmail_core::b64u(&islandmail_core::random_bytes::<32>()),
            seq: 1,
            members: vec![],
            nodes: vec![NodeEntry { name: "n".into(), key: fmt_key(&me.public()), addrs: vec![], names: vec![] }],
            relays: vec![],
        };
        let path = std::env::temp_dir().join(format!("islandmail-node-net-{}.sqlite", islandmail_core::b64u(&islandmail_core::random_bytes::<9>())));
        let (tx, _rx) = mpsc::channel(32);
        let recipients = list.all_keys();
        let node = Node::new(Store::open(&path).unwrap(), list, me, Opts::default(), tx);
        let v = Verified { sender_sub: "s".into() };
        let mut ids = Vec::new();
        for i in 0..5 {
            let body = Body { text: format!("{i}").repeat(10_000), ..Default::default() };
            let e = Envelope::seal(
                Draft {
                    thread: "t",
                    parents: vec![],
                    ts: islandmail_core::now_ts(),
                    from: "a.x",
                    to: "all",
                    mode: Mode::Members,
                    body: &body,
                    blobs: vec![],
                    attest: Attest { key: fmt_key(&node.seed.public()), digest: String::new(), sig: i.to_string(), cert: None },
                    recipients: &recipients,
                },
                &node.seed,
            )
            .unwrap();
            let o = e.open_for([&node.seed]).unwrap().unwrap();
            let read = crate::store::Read { header: &o.header, v: &v, ck: &o.ck };
            node.store.insert_with(&e, Some(read), Some("x"), "[]", None, 0, &Default::default()).unwrap().unwrap();
            ids.push(e.id);
        }
        ids.insert(2, "0".repeat(64)); // one id the peer does not have
        let one = node.store.envelopes(&ids[..1]).unwrap()[0].len();
        // Room for two envelopes: the answer covers the first three ids (the missing one is skipped and counted), and
        // the asker continues from the fourth.
        let (got, taken) = get_within(&node, &ids, one * 2 + 10).unwrap();
        assert_eq!((got.len(), taken), (2, 3));
        let (got, taken) = get_within(&node, &ids[3..], one * 2 + 10).unwrap();
        assert_eq!((got.len(), taken), (2, 2));
        let (got, taken) = get_within(&node, &ids[5..], one * 2 + 10).unwrap();
        assert_eq!((got.len(), taken), (1, 1));
        // Budget smaller than one envelope: still one per answer, so the asker always progresses.
        let (got, taken) = get_within(&node, &ids, 1).unwrap();
        assert_eq!((got.len(), taken), (1, 1));
        let (got, taken) = get_within(&node, &ids, usize::MAX).unwrap();
        assert_eq!((got.len(), taken), (5, 6));
        let _ = std::fs::remove_file(path);
    }

    /// Running nodes on loopback whose trust files are `lists[i]`, syncing every second.
    async fn running(lists: &[islandmail_core::MemberList], seeds: &[Seed], certs: &[islandmail_core::Cert])
        -> Result<Vec<(Arc<Node>, Net)>> {
        let dir = std::env::temp_dir().join(format!("islandmail-anchor-loop-{}", islandmail_core::b64u(&islandmail_core::random_bytes::<9>())));
        let mut out = Vec::new();
        for (i, (list, seed)) in lists.iter().zip(seeds).enumerate() {
            std::fs::create_dir_all(dir.join(format!("n{i}")))?;
            let cfg: Config = serde_json::from_value(serde_json::json!({
                "data_dir": dir.join(format!("n{i}")), "members_file": dir.join("unused.json"), "node_key_file": "unused", "sync_secs": 1 }))?;
            let (tx, rx) = mpsc::channel(32);
            let node = Arc::new(Node::new(Store::open(&dir.join(format!("{i}.sqlite")))?, list.clone(), seed.clone(), Opts::default(), tx));
            certs.iter().for_each(|c| { node.take_cert(c).unwrap(); });
            let addr: SocketAddrV4 = list.nodes.iter().find(|n| n.key == fmt_key(&seed.public())).unwrap().addrs[0].parse()?;
            out.push((node.clone(), (addr, cfg, rx)));
        }
        let mut nets = Vec::new();
        for (node, (addr, cfg, rx)) in out {
            let net = start_with(endpoint_builder(false).bind_addr(addr)?, &cfg, node.clone(), rx).await?;
            nets.push((node, net));
        }
        Ok(nets)
    }

    fn free_udp() -> String {
        let s = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        s.local_addr().unwrap().to_string()
    }

    fn day_anchor(seed: &Seed, network: &str, day: &str, hash: &str, ms: i64) -> islandmail_core::anchor::Anchor {
        let key = islandmail_core::sigs::KeyPair::new(seed.clone(), islandmail_core::sigs::SUITE_HYBRID).unwrap();
        islandmail_core::anchor::Anchor::sign(&key, network, day, hash, &islandmail_core::ts_from_millis(ms))
    }

    async fn until(what: &str, f: impl Fn() -> bool) {
        let ok = tokio::time::timeout(Duration::from_secs(40), async {
            while !f() { tokio::time::sleep(Duration::from_millis(200)).await; }
        }).await;
        assert!(ok.is_ok(), "{what}");
    }

    /// Nodes a and c run the real sync loop; b, the third node of the trust file, stays offline. Two days:
    /// - day 1 is fixed at a (a and b anchored {e}). a and c both hold e and x, so their day hashes match: a has x as
    ///   late, c took it before it knew of the fixing. Only proving a fixed day whose hash matches marks x late at c.
    /// - day 2 is fixed at a (a and b anchored the empty day), while c holds another hash from b. Only fetching anchors
    ///   for a day already fixed here shows a that b equivocated, so the day is fixed nowhere.
    #[tokio::test]
    async fn the_sync_loop_refetches_fixed_days_and_proves_matching_ones() -> Result<()> {
        use crate::node::tests::envelope_dated;
        let (a, b, c, dana) = (Seed::generate(), Seed::generate(), Seed::generate(), Seed::generate());
        let addrs = [free_udp(), String::new(), free_udp()];
        let list = islandmail_core::MemberList { network_bound_only: false,
            v: 1, network: islandmail_core::b64u(&islandmail_core::random_bytes::<32>()), seq: 1, members: vec![], relays: vec![],
            nodes: [&a, &b, &c].iter().zip(&addrs).enumerate().map(|(i, (s, addr))| NodeEntry {
                name: format!("n{i}"), key: fmt_key(&s.public()), addrs: if addr.is_empty() { vec![] } else { vec![addr.clone()] },
                names: if i == 0 { vec!["dana".into()] } else { vec![] } }).collect(),
        };
        let now = islandmail_core::now_millis();
        let day = 86_400_000;
        let cert = islandmail_core::Cert::issue(&a, None, "dana", &dana.public(), &islandmail_core::ts_from_millis(now - 10 * day));
        let nodes = running(&[list.clone(), list.clone()], &[a.clone(), c.clone()], std::slice::from_ref(&cert)).await?;
        let (na, nc) = (&nodes[0].0, &nodes[1].0);
        let net = &list.network;
        let d1 = islandmail_core::anchor::day_of(now - 3 * day);
        let e = envelope_dated(na, &dana, "dana", "e", Some(cert.clone()), islandmail_core::ts_from_millis(now - 3 * day));
        let x = envelope_dated(na, &dana, "dana", "x", Some(cert), islandmail_core::ts_from_millis(now - 3 * day + 1));
        nc.ingest(e.clone())?.context("e at c")?;
        nc.ingest(x.clone())?.context("x at c")?;
        na.ingest(e)?.context("e at a")?;
        let fixed = na.store.anchored_hash(&d1)?;
        na.take_anchor(&day_anchor(&a, net, &d1, &fixed, now - day), now)?;
        na.take_anchor(&day_anchor(&b, net, &d1, &fixed, now - day), now)?;
        na.ingest(x.clone())?.context("x at a")?;
        assert!(na.store.arrival(&x.id)?.unwrap().1, "late at a");
        assert_eq!(na.store.served_day_hashes(&na.served())?.get(&d1), nc.store.served_day_hashes(&nc.served())?.get(&d1));
        let d2 = islandmail_core::anchor::day_of(now - 4 * day);
        let empty = na.store.anchored_hash(&d2)?;
        let other = |n: u8| format!("1:{}", format!("{n:x}").repeat(64));
        na.take_anchor(&day_anchor(&a, net, &d2, &empty, now - day), now)?;
        na.take_anchor(&day_anchor(&b, net, &d2, &empty, now - day), now)?;
        nc.take_anchor(&day_anchor(&b, net, &d2, &other(1), now - day), now)?;
        nc.take_anchor(&day_anchor(&c, net, &d2, &other(2), now - day), now)?;
        assert!(na.fixed_day(&d2)?.is_some());
        until("c marks x late, proving day 1 although its day hash matches a's",
              || nc.store.arrival(&x.id).unwrap().unwrap().1).await;
        until("a fetches day 2's anchors though the day is fixed there, and sees b equivocate",
              || na.fixed_day(&d2).unwrap().is_none()).await;
        for (_, net) in nodes {
            net.shutdown().await?;
        }
        Ok(())
    }

    /// c's trust file lists 40 more nodes than a's, and c holds their anchors for a day. a takes only its own trust
    /// file's anchors from c, so the over-long answer neither aborts the session nor costs a verification each, and
    /// mail that only sync carries (written before a was up) still arrives.
    #[tokio::test]
    async fn anchors_from_a_wider_trust_file_do_not_stop_a_sync() -> Result<()> {
        use crate::node::tests::envelope_dated;
        let (a, c, olga) = (Seed::generate(), Seed::generate(), Seed::generate());
        let extra: Vec<Seed> = (0..40).map(|_| Seed::generate()).collect();
        let addrs = [free_udp(), free_udp()];
        let entry = |i: usize, s: &Seed, addrs: Vec<String>, names: Vec<String>| NodeEntry {
            name: format!("n{i}"), key: fmt_key(&s.public()), addrs, names };
        let base = islandmail_core::MemberList { network_bound_only: false,
            v: 1, network: islandmail_core::b64u(&islandmail_core::random_bytes::<32>()), seq: 1, members: vec![], relays: vec![],
            nodes: vec![entry(0, &a, vec![addrs[0].clone()], vec![]), entry(1, &c, vec![addrs[1].clone()], vec!["olga".into()])],
        };
        let mut wide = base.clone();
        wide.nodes.extend(extra.iter().enumerate().map(|(i, s)| entry(i + 2, s, vec![], vec![])));
        let now = islandmail_core::now_millis();
        let day = 86_400_000;
        let cert = islandmail_core::Cert::issue(&c, None, "olga", &olga.public(), &islandmail_core::ts_from_millis(now - 10 * day));
        let nodes = running(&[base.clone(), wide], &[a, c], std::slice::from_ref(&cert)).await?;
        let (na, nc) = (&nodes[0].0, &nodes[1].0);
        let d = islandmail_core::anchor::day_of(now - 3 * day);
        let h = nc.store.anchored_hash(&d)?;
        for s in &extra {
            assert!(nc.take_anchor(&day_anchor(s, &base.network, &d, &h, now - day), now)?);
        }
        let m = envelope_dated(nc, &olga, "olga", "only sync carries this", Some(cert), islandmail_core::ts_from_millis(now - 5 * day));
        nc.ingest(m.clone())?.context("m at c")?;
        until("a gets m from c by sync", || na.store.has(&m.id).unwrap()).await;
        assert!(na.store.anchors(std::slice::from_ref(&d))?.iter().all(|x| x.node != fmt_key(&extra[0].public())));
        for (_, net) in nodes {
            net.shutdown().await?;
        }
        Ok(())
    }

    #[tokio::test]
    async fn trust_file_changes_cut_off_sessions_on_their_own_timer() {
        let (me, alice) = (Seed::generate(), Seed::generate());
        let dir = std::env::temp_dir().join(format!("islandmail-node-trust-{}", islandmail_core::b64u(&islandmail_core::random_bytes::<9>())));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("members.json");
        let network = islandmail_core::b64u(&islandmail_core::random_bytes::<32>());
        let list = |seq: u64, with_alice: bool| islandmail_core::MemberList { network_bound_only: false,
            v: 1, network: network.clone(), seq,
            members: if with_alice {
                vec![islandmail_core::Member { name: "a.alice".into(), sub: "agent:a.alice".into(), key: fmt_key(&alice.public()), aid: None, kel_sn: None }]
            } else { vec![] },
            nodes: vec![NodeEntry { name: "n".into(), key: fmt_key(&me.public()), addrs: vec![], names: vec![] }],
            relays: vec![],
        };
        std::fs::write(&file, serde_json::to_vec(&list(1, true)).unwrap()).unwrap();
        let cfg: Config = serde_json::from_value(serde_json::json!({
            "data_dir": dir, "node_key_file": dir.join("node.seed"), "members_file": file })).unwrap();
        let (tx, _rx) = mpsc::channel(4);
        let store = Store::open(&dir.join("mail.sqlite")).unwrap();
        store.bind_roster(&me.public(), &list(1, true)).unwrap();
        let node = Arc::new(Node::new(store, list(1, true), me.clone(), Opts::default(), tx));
        let tok = islandmail_core::agent_token::mint(&alice, None, "a.alice", "agent:a.alice", &me.public(), islandmail_core::now_millis(), 600);
        let who = node.verify(&tok).unwrap();
        let mut trust = node.trust.subscribe();
        trust.mark_unchanged();
        let adopted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let a2 = adopted.clone();
        let watcher = tokio::spawn(watch_trust_file(cfg, node.clone(), move || { a2.fetch_add(1, std::sync::atomic::Ordering::SeqCst); }));
        tokio::time::sleep(Duration::from_millis(1500)).await;
        assert!(!trust.has_changed().unwrap(), "an unchanged file is not adopted again");
        std::fs::write(&file, serde_json::to_vec(&list(2, false)).unwrap()).unwrap();
        tokio::time::timeout(TRUST_POLL * 3, trust.changed()).await.expect("sessions are woken within seconds").unwrap();
        assert!(!node.active(&who), "the removed agent's session is over");
        assert_eq!(adopted.load(std::sync::atomic::Ordering::SeqCst), 1);
        watcher.abort();
        let _ = watcher.await;
        drop(node);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
