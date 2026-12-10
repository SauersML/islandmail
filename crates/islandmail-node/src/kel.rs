//! Key event logs on the node (docs/identity-rotation.md): which objects it keeps and forwards, which log speaks for
//! which agent name, how the roster follows a log's current key, the receipts this node signs as a witness, and the
//! revocations a home node issues for keys its agents replaced or killed.

use std::collections::{HashMap, HashSet};

use anyhow::{anyhow, bail, ensure, Result};
use islandmail_core::addr::{norm, same};
use islandmail_core::kel::{self, Ended, Event, KeyUse, Log, Object, Payload, Receipt, State, Status};
use islandmail_core::keys::{fmt_key, PublicKey, Seed};
use islandmail_core::members::{Agent, MemberList};
use islandmail_core::{b64u, Cert, Revocation};
use rusqlite::{params, OptionalExtension};
use serde_json::{json, Value};

use crate::node::Node;
use crate::store::Store;

/// Objects kept per log (events with their copies, receipts, vouches and kills).
pub const MAX_OBJECTS_PER_AID: i64 = 1024;
/// Distinct rotation (or recovery) events kept per (log, sn): two already prove a fork.
const MAX_CANDIDATES: usize = 2;
/// Kills kept per event (each lowering the cutoff).
const MAX_KILLS: usize = 4;
/// Most objects (and bytes) one sync answer carries.
pub const SYNC_PAGE: usize = 512;
pub const SYNC_PAGE_BYTES: usize = 4 << 20;

const K_INCEPTION: i64 = 1;
const K_ROTATION: i64 = 2;
const K_RECOVERY: i64 = 3;
const K_RECEIPT: i64 = 4;
const K_VOUCH: i64 = 5;
const K_KILL: i64 = 6;

/// (kind, sn, the event digest it is or names).
fn shape(o: &Object) -> (i64, u32, kel::Digest) {
    match o {
        Object::Event(e) => (match e.payload { Payload::Inception { .. } => K_INCEPTION, Payload::Rotation { .. } => K_ROTATION,
                                               Payload::Recovery { .. } => K_RECOVERY }, e.sn, e.digest()),
        Object::Receipt(r) => (if r.kind == kel::VOUCH { K_VOUCH } else { K_RECEIPT }, r.sn, r.digest),
        Object::Kill(k) => (K_KILL, k.sn, k.digest),
    }
}

impl Store {
    /// Ok(true) when new. Refused past MAX_OBJECTS_PER_AID for one log.
    pub fn kel_put(&self, o: &Object, raw: &[u8], now_ms: i64) -> Result<bool> {
        let db = self.conn();
        let aid = o.aid();
        let hash = blake3::hash(raw);
        if db.query_row("SELECT 1 FROM kel_objects WHERE hash = ?", [hash.as_bytes()], |_| Ok(())).optional()?.is_some() {
            return Ok(false);
        }
        let held: i64 = db.query_row("SELECT count(*) FROM kel_objects WHERE aid = ?", [&aid[..]], |r| r.get(0))?;
        ensure!(held < MAX_OBJECTS_PER_AID, "this node already holds {MAX_OBJECTS_PER_AID} objects of {}", kel::fmt_aid(&aid));
        let (kind, sn, digest) = shape(o);
        Ok(db.execute("INSERT OR IGNORE INTO kel_objects (hash, aid, kind, sn, ref, raw, seen) VALUES (?, ?, ?, ?, ?, ?, ?)",
                      params![hash.as_bytes(), &aid[..], kind, sn, &digest[..], raw, now_ms])? > 0)
    }

    /// Every object of a log, in the order this node took them.
    pub fn kel_raw(&self, aid: &kel::Digest) -> Result<Vec<Vec<u8>>> {
        let db = self.conn();
        let mut st = db.prepare("SELECT raw FROM kel_objects WHERE aid = ? ORDER BY rowid")?;
        let rows = st.query_map([&aid[..]], |r| r.get::<_, Vec<u8>>(0))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn kel_log(&self, aid: &kel::Digest) -> Result<Log> {
        // Stored objects were checked on the way in; one that no longer parses (a newer build's) is skipped.
        Ok(Log::from_objects(self.kel_raw(aid)?.iter().filter_map(|raw| Object::decode(raw).ok())))
    }

    /// The distinct event digests of `kind` at (aid, sn).
    fn kel_digests(&self, aid: &kel::Digest, sn: u32, kind: i64) -> Result<Vec<kel::Digest>> {
        let db = self.conn();
        let mut st = db.prepare("SELECT DISTINCT ref FROM kel_objects WHERE aid = ? AND sn = ? AND kind = ?")?;
        let rows = st.query_map(params![&aid[..], sn, kind], |r| r.get::<_, Vec<u8>>(0))?;
        rows.map(|r| r?.try_into().map_err(|_| anyhow!("bad stored digest"))).collect()
    }

    /// An establishment event of the log with this digest, if held.
    fn kel_event(&self, aid: &kel::Digest, digest: &kel::Digest) -> Result<Option<Event>> {
        let db = self.conn();
        let raw: Option<Vec<u8>> = db.query_row(
            "SELECT raw FROM kel_objects WHERE aid = ? AND ref = ? AND kind IN (1, 2, 3) ORDER BY rowid LIMIT 1",
            params![&aid[..], &digest[..]], |r| r.get(0)).optional()?;
        Ok(raw.and_then(|r| Event::decode(&r).ok()))
    }

    /// The log a name is bound to here (the first acceptable inception this node took for it).
    pub fn kel_binding(&self, name: &str) -> Result<Option<kel::Digest>> {
        let db = self.conn();
        let raw: Option<Vec<u8>> = db.query_row("SELECT aid FROM kel_bind WHERE lname = ?", [norm(name)], |r| r.get(0)).optional()?;
        Ok(raw.and_then(|r| r.try_into().ok()))
    }

    fn kel_bind(&self, name: &str, aid: &kel::Digest, now_ms: i64) -> Result<bool> {
        Ok(self.conn().execute("INSERT OR IGNORE INTO kel_bind (lname, aid, at) VALUES (?, ?, ?)",
                               params![norm(name), &aid[..], now_ms])? > 0)
    }

    pub fn kel_bindings(&self) -> Result<Vec<(String, kel::Digest)>> {
        let db = self.conn();
        let mut st = db.prepare("SELECT lname, aid FROM kel_bind ORDER BY lname")?;
        let rows = st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?)))?;
        Ok(rows.filter_map(|r| r.ok()).filter_map(|(n, a)| Some((n, a.try_into().ok()?))).collect())
    }

    /// Objects after `after` (a position from an earlier page), at most SYNC_PAGE or about SYNC_PAGE_BYTES: (base64url
    /// objects, the position to ask from next, whether more follow).
    pub fn kel_page(&self, after: i64) -> Result<(Vec<String>, i64, bool)> {
        let db = self.conn();
        let mut st = db.prepare("SELECT rowid, raw FROM kel_objects WHERE rowid > ? ORDER BY rowid LIMIT ?")?;
        let rows = st.query_map(params![after, SYNC_PAGE as i64 + 1], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, Vec<u8>>(1)?)))?;
        let (mut out, mut last, mut bytes, mut more) = (Vec::new(), after, 0usize, false);
        for row in rows {
            let (id, raw) = row?;
            if out.len() == SYNC_PAGE || (!out.is_empty() && bytes + raw.len() > SYNC_PAGE_BYTES) {
                more = true;
                break;
            }
            bytes += raw.len();
            out.push(b64u(&raw));
            last = id;
        }
        Ok((out, last, more))
    }
}

/// What the node knows of the logs it accepts: the state of each, by normalized agent name.
#[derive(Clone, Debug, Default)]
pub struct KelView {
    pub states: HashMap<String, State>,
}

impl KelView {
    pub fn of(&self, name: &str) -> Option<&State> {
        self.states.get(&norm(name))
    }

    /// The key that signs for `name` now, if a log speaks for it: None when the log has none (frozen, dead or
    /// killed), Some(None) wrapped in the outer Some.
    pub fn signing_key(&self, name: &str) -> Option<Option<PublicKey>> {
        self.of(name).map(|s| s.signing_key().map(|k| k.id()))
    }

    /// The full key for `key` in whichever log has it, when that log made it hybrid.
    pub fn hybrid_key(&self, key: &PublicKey) -> Option<islandmail_core::sigs::KeySpec> {
        self.states.values().find_map(|s| s.era(key)).map(|e| e.key.clone()).filter(|k| k.is_hybrid())
    }

    /// The full key of `name`'s log for `key`, when the log made it hybrid: it signs only with both halves.
    pub fn hybrid(&self, name: &str, key: &PublicKey) -> Option<islandmail_core::sigs::KeySpec> {
        self.of(name).and_then(|s| s.era(key)).map(|e| e.key.clone()).filter(|k| k.is_hybrid())
    }
}

/// Agent entries for `name` at key `k` under log state `s`: from the trust file pin (if it pins this log's name) and
/// from certificates for `k` by trusted nodes whose names cover it. None when nothing vouches for the key here.
fn agent_for(list: &MemberList, s: &State, k: PublicKey, certs: &[Cert], at_ms: i64) -> Option<Agent> {
    let era_keys: HashSet<String> = s.eras.iter().map(|e| fmt_key(&e.key.id())).collect();
    let pin = list.member_by_name(&s.name).filter(|m| era_keys.contains(&m.key) && m.sub == s.sub);
    let kk = fmt_key(&k);
    let mut group: Vec<(PublicKey, Cert)> = certs.iter()
        .filter(|c| same(&c.name, &s.name) && c.key == kk && c.issued_by(at_ms) && c.check(list).is_ok())
        .filter(|c| list.nodes.iter().any(|n| n.key == c.node && n.covers(&s.name)))
        .filter_map(|c| Some((c.node_key().ok()?, c.clone())))
        .collect();
    group.sort_unstable_by_key(|(n, _)| *n);
    group.dedup_by_key(|(n, _)| *n);
    if pin.is_none() && (group.is_empty() || s.sub != islandmail_core::cert::agent_sub(&s.name)) {
        return None;
    }
    let (homes, certs) = group.into_iter().unzip();
    Some(Agent { name: pin.map_or_else(|| s.name.clone(), |m| m.name.clone()), sub: s.sub.clone(), key: k, homes, certs,
                 pinned: pin.is_some(), hybrid: s.era(&k).map(|e| e.key.clone()).filter(|k| k.is_hybrid()) })
}

/// The agents a log speaks for, at `at_ms`: entries for the log's earlier keys go, and the key allowed at that time
/// (`allowed`) comes in, with its homes from certificates for it. Agents of names no log speaks for are unchanged.
pub fn apply(view: &KelView, list: &MemberList, mut agents: Vec<Agent>, certs: &[Cert], at_ms: i64,
             allowed: &dyn Fn(&State) -> Vec<PublicKey>) -> Vec<Agent> {
    for s in view.states.values() {
        let era_keys: HashSet<PublicKey> = s.eras.iter().map(|e| e.key.id()).collect();
        let keep = allowed(s);
        agents.retain(|a| !(same(&a.name, &s.name) && era_keys.contains(&a.key) && !keep.contains(&a.key)));
        // A key the log made hybrid signs only with both halves, however the agent entry came about.
        for a in agents.iter_mut().filter(|a| same(&a.name, &s.name) && keep.contains(&a.key)) {
            a.hybrid = s.era(&a.key).map(|e| e.key.clone()).filter(|k| k.is_hybrid());
        }
        for k in keep {
            if agents.iter().any(|a| same(&a.name, &s.name) && a.key == k) { continue; }
            // The log's key for a pinned name: the pin entry with this key (its homes from certificates for it).
            if let Some(a) = agent_for(list, s, k, certs, at_ms) {
                agents.push(a);
            }
        }
    }
    agents
}

impl Node {
    pub fn kel_view(&self) -> KelView {
        self.kel.read().unwrap().clone()
    }

    /// The window in which mail by a key replaced through a co-signed rotation still lands (relay_days).
    fn relay_ms(&self) -> u64 {
        let days = if self.opts.relay_days == 0 { crate::store::RELAY_DAYS } else { self.opts.relay_days };
        days * 86_400_000
    }

    /// The states of the logs this host accepts, by name. A pin's `aid` decides for its name; otherwise the name's
    /// binding (the first acceptable inception taken here). A pin's `kel_sn` floor: a log behind it signs nothing.
    pub(crate) fn kel_resolve(&self, list: &MemberList) -> KelView {
        let now = islandmail_core::now_millis().max(0) as u64;
        let mut bound: HashMap<String, kel::Digest> = self.store.kel_bindings().unwrap_or_default().into_iter().collect();
        for m in &list.members {
            if let Some(aid) = m.aid.as_deref().and_then(|a| kel::parse_aid(a).ok()) {
                bound.insert(norm(&m.name), aid);
            }
        }
        let mut out = KelView::default();
        for (lname, aid) in bound {
            let state = self.store.kel_log(&aid).and_then(|log| log.resolve(&aid, now));
            let mut s = match state {
                Ok(s) if norm(&s.name) == lname => s,
                Ok(_) => continue,
                Err(e) => { tracing::debug!("key event log {}: {e:#}", kel::fmt_aid(&aid)); continue }
            };
            if list.member_by_name(&lname).is_some_and(|m| m.aid.is_none() && !s.eras.iter().any(|e| fmt_key(&e.key.id()) == m.key)) {
                continue; // the trust file now pins the name to a key this log never had: the pin decides
            }
            let floor = list.member_by_name(&lname).filter(|m| m.aid.as_deref() == Some(&kel::fmt_aid(&aid))).and_then(|m| m.kel_sn);
            if floor.is_some_and(|f| s.sn < f) {
                tracing::warn!("{}: its key event log here is at sn {}, below the trust file's kel_sn {}: no key signs for it until \
                                the log catches up", s.name, s.sn, floor.unwrap_or(0));
                s.status = Status::Frozen;
            }
            out.states.insert(lname, s);
        }
        out
    }

    /// The roster under the logs: each name a log speaks for keeps only the log's signing key.
    pub(crate) fn kel_roster(&self, view: &KelView, list: &MemberList, base: Vec<Agent>, certs: &[Cert]) -> Vec<Agent> {
        apply(view, list, base, certs, i64::MAX, &|s| s.signing_key().map(|k| k.id()).into_iter().collect())
    }

    /// The agents to check a message dated `ts_ms` against, judged at `cut` (`Standing::revocation_cut`: when a
    /// majority fixed its day, else now): a log's current key from its time on, and an earlier key for messages dated
    /// before a co-signed rotation replaced it, within relay_days of it. A key that was killed, or replaced without its
    /// co-signature or by a recovery, is presumed stolen from then on: whatever date its mail carries, it counts only
    /// in a day fixed before that (day anchors), as a revocation does.
    pub(crate) fn kel_agents_at(&self, list: &MemberList, agents: Vec<Agent>, certs: &[Cert], ts_ms: i64, cut: i64) -> Vec<Agent> {
        let view = self.kel.read().unwrap().clone();
        let now = islandmail_core::now_millis().max(0) as u64;
        let relay = self.relay_ms();
        let at = ts_ms.max(0) as u64;
        apply(&view, list, agents, certs, ts_ms, &|s| {
            s.eras.iter().filter(|e| {
                let stolen = [e.killed, e.until.filter(|(_, how)| *how != Ended::CosignedRotation).map(|(t, _)| t)];
                stolen.into_iter().flatten().min().is_none_or(|t| (cut as i128) < t as i128) && match s.key_use(&e.key.id(), at) {
                    KeyUse::Current => true,
                    KeyUse::Earlier(Ended::CosignedRotation) => e.until.is_some_and(|(t, _)| now < t.saturating_add(relay)),
                    KeyUse::Earlier(_) => true,
                    KeyUse::No => false,
                }
            }).map(|e| e.key.id()).collect()
        })
    }

    /// Whether `c` certifies a key of a log this host accepts, by a trusted node whose names cover it (a pin otherwise
    /// takes only its pinned key: certificates for the log's later keys are how its homes follow it).
    pub(crate) fn kel_accepts_cert(&self, list: &MemberList, c: &Cert) -> bool {
        let view = self.kel.read().unwrap();
        let Some(s) = view.of(&c.name) else { return false };
        s.eras.iter().any(|e| fmt_key(&e.key.id()) == c.key)
            && list.nodes.iter().any(|n| n.key == c.node && n.covers(&c.name)) && c.check(list).is_ok()
    }

    /// A KEL object from a peer, the API or this node. Ok(true) when new here; `announce` gossips it on.
    pub fn take_kel(&self, raw: &[u8], announce: bool) -> Result<bool> {
        let new = self.store_kel(raw, announce)?;
        if new {
            self.refresh();
            self.kel_duties();
        }
        Ok(new)
    }

    /// `take_kel` without settling (refresh and duties): sync takes a page, then settles once.
    pub fn store_kel(&self, raw: &[u8], announce: bool) -> Result<bool> {
        ensure!(raw.len() <= kel::MAX_EVENT, "KEL object over {} bytes", kel::MAX_EVENT);
        let o = Object::decode(raw)?;
        let now = islandmail_core::now_millis();
        let aid = match &o { Object::Event(e) => e.aid, Object::Receipt(r) => r.aid, Object::Kill(k) => k.aid };
        let icp = match &o {
            // A log belongs to one network (docs/identity-rotation.md, Scope): another network's is never stored.
            Object::Event(e) => {
                ensure!(e.net == self.network_id()?, "a key event of another network");
                (e.kind() == kel::KIND_INCEPTION).then(|| e.clone())
            }
            _ => None,
        };
        match &icp {
            Some(e) => self.accept_inception(e)?,
            None => ensure!(self.accepts_aid(&aid)?, "an object of a key event log this host does not accept"),
        }
        let mut log = self.store.kel_log(&aid)?;
        // Only what changes the log is kept: a copy's signatures that verify, one receipt per witness and event.
        let kept = match &o {
            Object::Event(e) => {
                if icp.is_none() { self.check_event(e, &log)?; }
                if !log.add(o.clone()) { return Ok(false) }
                Object::Event(log.events[&e.digest()].last().expect("just added").clone())
            }
            Object::Receipt(r) => {
                if log.receipts.iter().any(|h| (h.witness, h.kind, h.digest) == (r.witness, r.kind, r.digest)) { return Ok(false) }
                self.check_receipt(r, &log)?;
                if !log.add(o.clone()) { return Ok(false) }
                o
            }
            Object::Kill(k) => {
                let e = log.events.get(&k.digest).map(|c| &c[0]).ok_or_else(|| anyhow!("a kill for an event not held here"))?;
                ensure!(e.sn == k.sn && k.verify(e.key()), "the kill is not signed by the key its event set");
                let held: Vec<&kel::Kill> = log.kills.iter().filter(|h| h.digest == k.digest).collect();
                // The lowest cutoff wins: a kill is kept only if it lowers it (at most 4 per event).
                if held.len() >= MAX_KILLS || held.iter().any(|h| h.cutoff <= k.cutoff) { return Ok(false) }
                o
            }
        };
        let raw = kept.encode();
        let new = self.store.kel_put(&kept, &raw, now)?;
        if let Some(Payload::Inception { name, .. }) = icp.as_ref().map(|e| &e.payload) {
            if self.store.kel_bind(name, &aid, now)? {
                tracing::info!("{name}: key event log {}", kel::fmt_aid(&aid));
            }
        }
        if new && announce {
            self.announce_kel(&raw);
        }
        Ok(new)
    }

    fn announce_kel(&self, raw: &[u8]) {
        let _ = self.trust_out.send(json!({ "kel": b64u(raw) }).to_string());
    }

    /// A receipt (of a rotation) or vouch (for a recovery) counts only from a witness its predecessor names: it is
    /// kept from such a witness, once per event, at most two events per (witness, kind, sn).
    fn check_receipt(&self, r: &Receipt, log: &kel::Log) -> Result<()> {
        ensure!(r.sn > 0, "no receipts for an inception");
        let named = log.events.values().map(|c| &c[0]).any(|e| e.sn + 1 == r.sn && e.witnesses().contains(&r.witness));
        ensure!(named, "{} is not a witness of this log at sn {}", fmt_key(&r.witness), r.sn);
        if r.kind == kel::RECEIPT {
            let e = log.events.get(&r.digest).map(|c| &c[0]).ok_or_else(|| anyhow!("a receipt for an event not held here"))?;
            ensure!(e.kind() == kel::KIND_ROTATION && e.sn == r.sn, "a receipt names a rotation");
        }
        let mine = log.receipts.iter().filter(|h| h.witness == r.witness && h.kind == r.kind && h.sn == r.sn).count();
        ensure!(mine < MAX_CANDIDATES, "that witness already signed two events at this sn");
        Ok(())
    }

    /// This node's network, as key events carry it: the trust file's `network`, base64url-decoded.
    pub fn network_id(&self) -> Result<kel::Digest> {
        network_bytes(&self.members.read().unwrap().network)
    }

    fn accepts_aid(&self, aid: &kel::Digest) -> Result<bool> {
        let list = self.members.read().unwrap();
        if list.members.iter().any(|m| m.aid.as_deref() == Some(&kel::fmt_aid(aid))) {
            return Ok(true);
        }
        drop(list);
        Ok(self.store.kel_bindings()?.iter().any(|(_, a)| a == aid))
    }

    /// An inception is kept when it may speak for its name here: its key is the name's pinned key (with the pin's sub),
    /// or a key a trusted node certified for the name, and no other log speaks for the name (the trust file's `aid`
    /// decides between two). The log extends trust from that key; it never creates it.
    fn accept_inception(&self, e: &Event) -> Result<()> {
        let Payload::Inception { name, sub, key, .. } = &e.payload else { unreachable!() };
        e.check_signatures()?;
        ensure!(!key.is_hybrid(), "a hybrid inception key: this release incepts from an existing Ed25519 key");
        let list = self.members.read().unwrap().clone();
        let pin = list.member_by_name(name);
        let aid_text = kel::fmt_aid(&e.aid);
        match pin.and_then(|m| m.aid.as_deref()) {
            Some(pinned) => ensure!(pinned == aid_text, "this host's trust file pins another key event log for {name}"),
            None => {
                if let Some(bound) = self.store.kel_binding(name)? {
                    ensure!(bound == e.aid, "{name} already has a key event log here ({}); a second inception for the \
                                             name is refused unless the trust file pins its aid", kel::fmt_aid(&bound));
                }
                let k = fmt_key(&key.id());
                let acceptable = match pin {
                    Some(m) => m.key == k && m.sub == *sub,
                    None => *sub == islandmail_core::cert::agent_sub(name) && self.store.certs_at(Some(name), i64::MAX)?
                        .iter().any(|c| c.key == k && list.accepts(c)),
                };
                ensure!(acceptable, "the inception key is not {name}'s key on this host (pinned or certified, with that sub)");
            }
        }
        Ok(())
    }

    /// A rotation or recovery is kept when its log is accepted here and it follows an event held here, with valid
    /// K (and R) signatures, a reveal that meets the commitment it answers, at most two candidates per kind and `sn`,
    /// and, for a recovery, a valid vouch from a witness its predecessor names (so strangers cannot fill the table).
    fn check_event(&self, e: &Event, log: &kel::Log) -> Result<()> {
        let prev = log.events.get(&e.prev).map(|c| &c[0]).ok_or_else(|| anyhow!("its previous event is not here yet"))?;
        ensure!(prev.sn + 1 == e.sn, "sn does not follow its previous event");
        e.check_signatures()?;
        let kind = match &e.payload {
            Payload::Rotation { reveal, .. } => {
                ensure!(kel::commitment(reveal) == *prev.next(), "the revealed key is not the committed rotation key");
                K_ROTATION
            }
            Payload::Recovery { eff, .. } => {
                ensure!(*eff >= e.ts.saturating_add(kel::RECOVERY_WAIT_MS), "a recovery takes effect 72 h after it is made");
                let w = prev.witnesses();
                let d = e.digest();
                ensure!(log.receipts.iter().any(|r| r.kind == kel::VOUCH && r.digest == d && w.contains(&r.witness)),
                        "a recovery is kept only with a witness's vouch");
                K_RECOVERY
            }
            Payload::Inception { .. } => unreachable!(),
        };
        let held = self.store.kel_digests(&e.aid, e.sn, kind)?;
        ensure!(held.contains(&e.digest()) || held.len() < MAX_CANDIDATES, "already two candidates at this sn");
        Ok(())
    }

    /// POST /api/kel/vouches (the operator of a witness node): vouch for a recovery, under the witness policy, then take
    /// the vouch and the recovery (gossiped on). A vouch is the operator's word that the agent lost both its keys; the
    /// recovery takes effect 72 h after it was made unless a receipted rotation predates that.
    pub fn kel_vouch(&self, raw: &[u8]) -> Result<Value> {
        let Object::Event(e) = Object::decode(raw)? else { bail!("expected a recovery event") };
        ensure!(matches!(e.payload, Payload::Recovery { .. }), "expected a recovery event, not a {}",
                if e.kind() == kel::KIND_ROTATION { "rotation" } else { "inception" });
        ensure!(e.net == self.network_id()?, "a key event of another network");
        let me = self.me();
        let view = self.kel_view();
        let s = view.states.values().find(|s| s.aid == e.aid)
            .ok_or_else(|| anyhow!("no key event log {} speaks for a name here", kel::fmt_aid(&e.aid)))?;
        ensure!(s.status != Status::Dead, "{}'s log is dead (two recoveries were vouched at one sn)", s.name);
        ensure!(e.sn == s.sn + 1 && e.prev == s.digest, "the recovery does not follow {}'s current event (sn {})", s.name, s.sn);
        ensure!(s.witnesses.contains(&me), "this node is not one of {}'s witnesses", s.name);
        let now = islandmail_core::now_millis();
        ensure!((i128::from(e.ts) - i128::from(now)).abs() <= i128::from(islandmail_core::cert::CERTIFY_SKEW_MS),
                "the recovery's time is more than 5 minutes from this node's clock (made too long ago? make it again)");
        let mut log = self.store.kel_log(&e.aid)?;
        let mine = |kind: u8| log.receipts.iter().filter(|r| r.witness == me && r.sn == e.sn && r.kind == kind)
            .map(|r| r.digest).collect::<Vec<_>>();
        let (vouched, receipted) = (mine(kel::VOUCH), mine(kel::RECEIPT));
        if let Some(d) = vouched.iter().find(|d| **d != e.digest()) {
            bail!("this node vouched another recovery at sn {} ({}); a second would kill the log", e.sn, &b64u(d)[..12]);
        }
        if !receipted.is_empty() {
            ensure!(log.revealed_after(s).len() >= 2,
                    "this node receipted a rotation at sn {}; it vouches there only with proof that the rotation key                      signed twice (a stolen rotation key)", e.sn);
        }
        log.add(Object::Event(e.clone()));
        ensure!(log.recoveries_after(s).iter().any(|r| r.digest() == e.digest()),
                "not a valid recovery of {}: its K signature, a key the log never used, a suite no lower, eff 72 h on, and                  witnesses that allow recovery (2 or more)", s.name);
        let name = s.name.clone();
        let v = Receipt::sign(&self.seed, kel::VOUCH, &e, now.max(0) as u64);
        self.take_kel(&v.encode(), true)?;
        self.take_kel(raw, true)?;
        tracing::info!("{name}: vouched for its recovery to {} (sn {})", e.key().to_text(), e.sn);
        Ok(json!({ "name": name, "vouched": b64u(&e.digest()), "eff": match e.payload {
            Payload::Recovery { eff, .. } => islandmail_core::ts_from_millis(eff as i64), _ => unreachable!() } }))
    }

    /// After a change: receipts this node owes as a witness, revocations it owes as a home node, retired held keys.
    pub fn kel_duties(&self) {
        let view = self.kel_view();
        let me = self.me();
        let now = islandmail_core::now_millis();
        for s in view.states.values() {
            if s.witnesses.contains(&me) && s.status != Status::Dead {
                if let Err(e) = self.witness(s, now) {
                    tracing::warn!("{}: receipting its rotation: {e:#}", s.name);
                }
            }
            if let Err(e) = self.revoke_replaced(s) {
                tracing::warn!("{}: revoking its replaced key: {e:#}", s.name);
            }
        }
        self.retire_held(&view);
        self.certify_identities();
    }

    /// A witness receipts at most one rotation per (log, sn), none where it vouched a recovery, and none while two
    /// rotations compete (a fork: an operator decides, by vouching a recovery).
    fn witness(&self, s: &State, now: i64) -> Result<()> {
        let log = self.store.kel_log(&s.aid)?;
        // Frozen by a fork with one receipted side: what follows that side is what the agent's next rotation builds on.
        let past = (s.status == Status::Frozen).then(|| log.past_fork(s)).flatten();
        let s = past.as_ref().unwrap_or(s);
        let me = self.me();
        let sn = s.sn + 1;
        if log.receipts.iter().any(|r| r.witness == me && r.aid == s.aid && r.sn == sn) {
            return Ok(());
        }
        let rots = log.rotations_after(s);
        let [rot] = rots.as_slice() else { return Ok(()) };
        let r = Receipt::sign(&self.seed, kel::RECEIPT, rot, now.max(0) as u64);
        tracing::info!("{}: receipted rotation to sn {sn} as a witness", s.name);
        self.take_kel(&r.encode(), true)?;
        Ok(())
    }

    /// A home node revokes its certificate for each key a log replaced or killed, so pre-KEL nodes follow too: from
    /// the event or kill for a key presumed stolen, and relay_days after a co-signed rotation (mail arriving before
    /// then still counts, as here).
    fn revoke_replaced(&self, s: &State) -> Result<()> {
        let me = fmt_key(&self.me());
        for era in &s.eras {
            let replaced = era.until.map(|(t, how)| if how == kel::Ended::CosignedRotation { t.saturating_add(self.relay_ms()) } else { t });
            let end = [replaced, era.killed].into_iter().flatten().min();
            let Some(end) = end else { continue };
            let key = fmt_key(&era.key.id());
            let Some(c) = self.store.cert(&me, &key)? else { continue };
            let ts = islandmail_core::ts_from_millis(end as i64);
            if self.store.revoked_at(&me, &key)?.is_some_and(|t| t <= end as i64) { continue; }
            let net = self.bound_network(&self.members.read().unwrap());
            let r = Revocation::sign(&self.seed, net.as_deref(), &c.name, &era.key.id(), &ts);
            if self.store.put_revocation(&r)? {
                tracing::info!("{}: revoked {key} from {ts} (replaced or killed in its key event log)", c.name);
                let _ = self.trust_out.send(json!({ "revocation": r }).to_string());
                self.refresh();
            }
        }
        Ok(())
    }

    /// Held seeds of keys a log replaced are kept in data_dir/retired-identities for relay_days after the replacement,
    /// for opening only: mail sealed to them before the senders saw the rotation still opens here.
    fn retire_held(&self, view: &KelView) {
        let Some(dir) = self.opts.data_dir.as_ref().map(|d| d.join(RETIRED_DIR)) else { return };
        for (name, seed) in self.held() {
            let Some(s) = view.of(&name) else { continue };
            let Some(era) = s.era(&seed.public()) else { continue };
            let Some((t, _)) = era.until else { continue };
            let until = t.saturating_add(self.relay_ms());
            if let Err(e) = retire(&dir, &name, &seed, until as i64) {
                tracing::warn!("{name}: keeping its replaced key for opening: {e:#}");
            }
        }
    }

    /// Retired seeds still in their window (expired ones are deleted).
    pub fn retired_seeds(&self) -> Vec<Seed> {
        let Some(dir) = self.opts.data_dir.as_ref().map(|d| d.join(RETIRED_DIR)) else { return vec![] };
        let now = islandmail_core::now_millis();
        let mut out = Vec::new();
        for entry in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
            let path = entry.path();
            let Ok(raw) = crate::config::read_private(&path) else { continue };
            let Ok(v) = serde_json::from_str::<Value>(&raw) else { continue };
            let (Some(until), Some(Ok(seed))) = (v["until"].as_i64(), v["seed"].as_str().map(Seed::from_hex)) else { continue };
            if until < now {
                let _ = std::fs::remove_file(&path);
                tracing::info!("deleted a retired identity key ({} days after its rotation)", self.relay_ms() / 86_400_000);
                continue;
            }
            out.push(seed);
        }
        out
    }

    /// GET /api/kel?name=: the log that speaks for `name` here, its state and its objects.
    pub fn kel_info(&self, name: &str) -> Result<Option<Value>> {
        let view = self.kel_view();
        let Some(s) = view.of(name) else { return Ok(None) };
        let objects: Vec<String> = self.store.kel_raw(&s.aid)?.iter().map(|r| b64u(r)).collect();
        let head = self.store.kel_event(&s.aid, &s.digest)?.map(|e| b64u(&e.encode()));
        Ok(Some(json!({
            "name": s.name, "sub": s.sub, "aid": kel::fmt_aid(&s.aid), "sn": s.sn, "digest": b64u(&s.digest),
            "key": s.key.to_text(), "next": b64u(&s.next), "status": format!("{:?}", s.status).to_lowercase(),
            "signing": s.signing_key().map(|k| k.to_text()), "id": fmt_key(&s.key.id()),
            "signing_id": s.signing_key().map(|k| fmt_key(&k.id())),
            "witnesses": s.witnesses.nodes.iter().map(fmt_key).collect::<Vec<_>>(), "tr": s.witnesses.tr, "tv": s.witnesses.tv,
            "pending_recovery": s.pending_recovery.map(|t| islandmail_core::ts_from_millis(t as i64)),
            "eras": s.eras.iter().map(|e| json!({
                "sn": e.sn, "key": e.key.to_text(), "from": islandmail_core::ts_from_millis(e.from_ms as i64),
                "until": e.until.map(|(t, _)| islandmail_core::ts_from_millis(t as i64)),
                "ended": e.until.map(|(_, how)| format!("{how:?}")),
                "killed": e.killed.map(|t| islandmail_core::ts_from_millis(t as i64)),
            })).collect::<Vec<_>>(),
            "head": head, "objects": objects,
        })))
    }

    /// POST /api/kel {objects: [base64url]}: take each (gossiped on when new). One result per object: "new", "known",
    /// or the reason it was refused.
    pub fn kel_submit(&self, v: &Value) -> Result<Value> {
        let objs = v["objects"].as_array().ok_or_else(|| anyhow!("expected {{\"objects\": [base64url, ...]}}"))?;
        ensure!(objs.len() <= 64, "at most 64 objects per request");
        let mut out = Vec::new();
        for o in objs {
            let raw = o.as_str().and_then(islandmail_core::b64u_decode).ok_or_else(|| anyhow!("objects are base64url"))?;
            out.push(match self.take_kel(&raw, true) {
                Ok(true) => json!("new"),
                Ok(false) => json!("known"),
                Err(e) => json!(format!("refused: {e:#}")),
            });
        }
        Ok(json!({ "results": out }))
    }
}

pub const RETIRED_DIR: &str = "retired-identities";

fn retire(dir: &std::path::Path, name: &str, seed: &Seed, until: i64) -> Result<()> {
    let path = dir.join(format!("{}.json", hex(&seed.public())));
    if path.exists() {
        return Ok(());
    }
    crate::private_fs::create_dir(dir)?;
    let body = json!({ "name": name, "key": fmt_key(&seed.public()), "seed": seed.to_hex(), "until": until });
    crate::private_fs::write(&path, body.to_string().as_bytes())?;
    tracing::info!("{name}: kept its replaced key {} for opening until {}", fmt_key(&seed.public()),
                   islandmail_core::ts_from_millis(until));
    Ok(())
}

fn network_bytes(network: &str) -> Result<kel::Digest> {
    islandmail_core::b64u_decode(network).and_then(|b| b.try_into().ok())
        .ok_or_else(|| anyhow!("the network id is not 32 bytes of base64url"))
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/* The `islandmail-node kel` command: build and sign events offline (seeds come on stdin, never in arguments). */

fn arg<'a>(v: &'a Value, k: &str) -> Result<&'a str> {
    v[k].as_str().ok_or_else(|| anyhow!("missing \"{k}\""))
}

fn seed_of(v: &Value, k: &str) -> Result<Seed> {
    Seed::from_hex(arg(v, k)?)
}

fn digest_of(v: &Value, k: &str) -> Result<kel::Digest> {
    let b = islandmail_core::b64u_decode(arg(v, k)?).ok_or_else(|| anyhow!("\"{k}\" is not base64url"))?;
    b.try_into().map_err(|_| anyhow!("\"{k}\" is not 32 bytes"))
}

fn witnesses_of(v: &Value) -> Result<kel::Witnesses> {
    let keys = v["witnesses"].as_array().map(|a| a.iter().map(|k| {
        islandmail_core::keys::parse_key(k.as_str().ok_or_else(|| anyhow!("witnesses are ed25519: keys"))?)
    }).collect::<Result<Vec<_>>>()).transpose()?.unwrap_or_default();
    kel::Witnesses::new(keys)
}

fn event_of(v: &Value, k: &str) -> Result<Event> {
    Event::decode(&islandmail_core::b64u_decode(arg(v, k)?).ok_or_else(|| anyhow!("\"{k}\" is not base64url"))?)
}

/// Describes any KEL object as JSON (for `kel show` and the client).
pub fn describe(o: &Object) -> Value {
    match o {
        Object::Event(e) => {
            let mut v = json!({ "type": match e.kind() { kel::KIND_INCEPTION => "inception", kel::KIND_ROTATION => "rotation", _ => "recovery" },
                                "aid": kel::fmt_aid(&e.aid), "sn": e.sn, "prev": b64u(&e.prev), "digest": b64u(&e.digest()),
                                "ts": islandmail_core::ts_from_millis(e.ts as i64), "key": e.key().to_text(), "next": b64u(e.next()),
                                "witnesses": e.witnesses().nodes.iter().map(fmt_key).collect::<Vec<_>>(),
                                "tr": e.witnesses().tr, "tv": e.witnesses().tv,
                                "signatures": e.sigs.iter().map(|(r, _)| match *r { kel::ROLE_KEY => "K", kel::ROLE_REVEAL => "R", _ => "P" }).collect::<Vec<_>>() });
            match &e.payload {
                Payload::Inception { name, sub, .. } => { v["name"] = json!(name); v["sub"] = json!(sub); }
                Payload::Rotation { reveal, cosigned, .. } => { v["reveal"] = json!(reveal.to_text()); v["cosigned"] = json!(cosigned); }
                Payload::Recovery { eff, .. } => { v["eff"] = json!(islandmail_core::ts_from_millis(*eff as i64)); }
            }
            v
        }
        Object::Receipt(r) => json!({ "type": if r.kind == kel::VOUCH { "vouch" } else { "receipt" }, "aid": kel::fmt_aid(&r.aid),
                                      "sn": r.sn, "digest": b64u(&r.digest), "witness": fmt_key(&r.witness),
                                      "ts": islandmail_core::ts_from_millis(r.ts as i64) }),
        Object::Kill(k) => json!({ "type": "kill", "aid": kel::fmt_aid(&k.aid), "sn": k.sn, "digest": b64u(&k.digest),
                                   "ts": islandmail_core::ts_from_millis(k.ts as i64), "cutoff": islandmail_core::ts_from_millis(k.cutoff as i64) }),
    }
}

/// `islandmail-node kel`: one JSON request on stdin, one JSON answer on stdout. Requests ("op"):
/// - key {seed}: the key spec and its rotation commitment;
/// - incept {seed, network, name, sub, next, witnesses?}: an inception for the network (the trust file's
///   `network`) signed by `seed` (K);
/// - rotate {head, seed, reveal, next, witnesses?, prior_seed?}: a rotation after `head` (the log's last event) to the
///   key of `seed` (K), revealing the key `reveal` (its R signature is added by sign-rotation), co-signed by
///   `prior_seed` (P) when given;
/// - sign-rotation {event, seed}: adds the R signature by the revealed key's seed;
/// - recover {head, seed, next, witnesses?}: a recovery after `head` to the key of `seed` (K), effective 72 h on; it
///   counts once the witnesses' operators vouch for it (`islandmail.py identity vouch`);
/// - kill {event, seed, cutoff?}: a kill of the key `event` set (cutoff in unix ms, default now);
/// - show {object}: an object described.
pub fn command(input: &str) -> Result<Value> {
    let v: Value = serde_json::from_str(input).map_err(|e| anyhow!("expected one JSON request on stdin: {e}"))?;
    let now = islandmail_core::now_millis().max(0) as u64;
    // A seed as the key of the given suite (an existing key's suite comes from the event that names it).
    let keypair_as = |k: &str, of: &islandmail_core::sigs::KeySpec| islandmail_core::sigs::KeyPair::new(seed_of(&v, k)?, of.suite());
    // The new current key of a rotation or recovery, and `key`'s: hybrid when "suite" is "hyb65".
    let suite = match v["suite"].as_str() {
        None | Some("ed25519") => islandmail_core::sigs::SUITE_ED25519,
        Some("hyb65") => islandmail_core::sigs::SUITE_HYBRID,
        Some(s) => bail!("unknown suite {s:?} (ed25519, hyb65)"),
    };
    let new_key = |k: &str| islandmail_core::sigs::KeyPair::new(seed_of(&v, k)?, suite);
    Ok(match arg(&v, "op")? {
        "key" => {
            let spec = new_key("seed")?.spec();
            json!({ "key": spec.to_text(), "id": fmt_key(&spec.id()), "commitment": b64u(&kel::commitment(&spec)) })
        }
        "sign" => {
            // An agent signature by a hybrid key (tokens, certify proofs): the client has no ML-DSA of its own.
            let msg = islandmail_core::b64u_decode(arg(&v, "msg")?).ok_or_else(|| anyhow!("\"msg\" is not base64url"))?;
            json!({ "sig": b64u(&islandmail_core::sigs::agent_sign(&seed_of(&v, "seed")?, true, &msg)) })
        }
        "incept" => {
            let k = islandmail_core::sigs::KeyPair::ed25519(seed_of(&v, "seed")?);
            let mut e = Event::inception(network_bytes(arg(&v, "network")?)?, arg(&v, "name")?, arg(&v, "sub")?, &k.spec(), digest_of(&v, "next")?, witnesses_of(&v)?, now)?;
            e.sign(kel::ROLE_KEY, &k);
            json!({ "event": b64u(&e.encode()), "aid": kel::fmt_aid(&e.aid) })
        }
        "rotate" => {
            let head = event_of(&v, "head")?;
            let k = new_key("seed")?;
            let reveal = islandmail_core::sigs::KeySpec::from_text(arg(&v, "reveal")?)?;
            ensure!(kel::commitment(&reveal) == *head.next(), "that is not the rotation key the log committed to");
            let prior = v.get("prior_seed").filter(|s| !s.is_null()).map(|_| keypair_as("prior_seed", head.key())).transpose()?;
            if let Some(p) = &prior {
                ensure!(p.spec() == *head.key(), "prior_seed is not the key the log's last event set");
            }
            let mut e = Event { net: head.net, aid: head.aid, sn: head.sn + 1, prev: head.digest(), ts: now,
                                payload: Payload::Rotation { reveal, key: k.spec(), next: digest_of(&v, "next")?,
                                                             witnesses: witnesses_of(&v)?, cosigned: prior.is_some() },
                                sigs: vec![] };
            e.sign(kel::ROLE_KEY, &k);
            if let Some(p) = &prior {
                e.sign(kel::ROLE_PRIOR, p);
            }
            json!({ "event": b64u(&e.encode()), "digest": b64u(&e.digest()) })
        }
        "sign-rotation" => {
            let mut e = event_of(&v, "event")?;
            let Payload::Rotation { reveal, .. } = &e.payload else { bail!("not a rotation") };
            let r = keypair_as("seed", reveal)?;
            ensure!(*reveal == r.spec(), "this seed is not the key the rotation reveals");
            e.sign(kel::ROLE_REVEAL, &r);
            e.check_signatures()?;
            json!({ "event": b64u(&e.encode()), "digest": b64u(&e.digest()) })
        }
        "recover" => {
            let head = event_of(&v, "head")?;
            let k = new_key("seed")?;
            let mut e = Event { net: head.net, aid: head.aid, sn: head.sn + 1, prev: head.digest(), ts: now,
                                payload: Payload::Recovery { key: k.spec(), next: digest_of(&v, "next")?,
                                                             witnesses: witnesses_of(&v)?, eff: now + kel::RECOVERY_WAIT_MS },
                                sigs: vec![] };
            e.sign(kel::ROLE_KEY, &k);
            json!({ "event": b64u(&e.encode()), "digest": b64u(&e.digest()) })
        }
        "kill" => {
            let e = event_of(&v, "event")?;
            let cutoff = v["cutoff"].as_u64().unwrap_or(now).min(now);
            let k = kel::Kill::sign(&keypair_as("seed", e.key())?, &e, now, cutoff)?;
            json!({ "kill": b64u(&k.encode()) })
        }
        "show" => describe(&Object::decode(&islandmail_core::b64u_decode(arg(&v, "object")?).ok_or_else(|| anyhow!("not base64url"))?)?),
        op => bail!("unknown op {op:?} (key, incept, rotate, sign-rotation, recover, kill, show)"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node::tests::{agent_token, envelope_at, homes, hold, setup, token};
    use islandmail_core::kel::{commitment, Kill, Witnesses, ROLE_KEY, ROLE_PRIOR, ROLE_REVEAL};
    use islandmail_core::sigs::KeyPair;

    fn now() -> u64 {
        islandmail_core::now_millis() as u64
    }

    fn incept(at: &Node, name: &str, sub: &str, cur: &Seed, next: &Seed, w: Witnesses) -> Event {
        let mut e = Event::inception(at.network_id().unwrap(), name, sub, &KeyPair::ed25519(cur.clone()).spec(),
                                     commitment(&KeyPair::ed25519(next.clone()).spec()), w, now()).unwrap();
        e.sign(ROLE_KEY, &KeyPair::ed25519(cur.clone()));
        e
    }

    /// A rotation after `head` from `cur` to `key`, revealing `reveal`, committing to `next`; co-signed by `cur` if given.
    fn rotate(head: &Event, cur: Option<&Seed>, reveal: &Seed, key: &Seed, next: &Seed, w: Witnesses, ts: u64) -> Event {
        let kp = |s: &Seed| KeyPair::ed25519(s.clone());
        let mut e = Event { net: head.net, aid: head.aid, sn: head.sn + 1, prev: head.digest(), ts,
                            payload: Payload::Rotation { reveal: kp(reveal).spec(), key: kp(key).spec(),
                                                         next: commitment(&kp(next).spec()), witnesses: w, cosigned: cur.is_some() },
                            sigs: vec![] };
        e.sign(ROLE_KEY, &kp(key));
        e.sign(ROLE_REVEAL, &kp(reveal));
        if let Some(c) = cur {
            e.sign(ROLE_PRIOR, &kp(c));
        }
        e
    }

    #[test]
    fn a_pinned_agent_rotates_and_its_old_key_stops_at_once() {
        let (node, alice, _node_b, list, _rx) = setup();
        let me = node.seed.public();
        let (r1, k1, r2) = (Seed::generate(), Seed::generate(), Seed::generate());
        let icp = incept(&node, "a.alice", "agent:alice@t", &alice, &r1, Witnesses::default());
        assert!(node.take_kel(&icp.encode(), true).unwrap());
        assert!(!node.take_kel(&icp.encode(), true).unwrap(), "idempotent");
        assert_eq!(node.kel_view().of("A.Alice").unwrap().sn, 0);
        // Nothing changes for peers until it rotates.
        let old = node.verify(&agent_token(&alice, &me)).unwrap();
        // The node will hold the new key once the agent writes it (a pending rotation in its identity file).
        hold(&node, "a.alice", &k1);
        let t0 = now();
        let rot = rotate(&icp, Some(&alice), &r1, &k1, &r2, Witnesses::default(), t0);
        assert!(node.take_kel(&rot.encode(), true).unwrap());
        // Tokens and sessions by the old key end now; the new key signs.
        assert!(!node.active(&old));
        assert!(node.verify(&agent_token(&alice, &me)).is_err());
        let who = node.verify(&agent_token(&k1, &me)).unwrap();
        assert_eq!(who.key, fmt_key(&k1.public()));
        let p = node.post(&who, &json!({"to": "all", "mode": "members", "thread": "t", "text": "new key"})).unwrap();
        assert!(p.row.wrapped_to.contains(&fmt_key(&k1.public())), "members mail is sealed to the new key");
        // Old-key mail: dated before the co-signed rotation it still lands (relay window); dated after, refused.
        let before = envelope_at(&node.seed, &list, &alice, "written before", islandmail_core::ts_from_millis(t0 as i64 - 60_000), "");
        assert!(node.ingest(before).unwrap().is_some());
        let after = envelope_at(&node.seed, &list, &alice, "written after", islandmail_core::ts_from_millis(t0 as i64 + 60_000), "");
        assert!(node.ingest(after).is_err());
        // A second inception for the name is refused; so is a rotation that reveals another key.
        let other = incept(&node, "a.alice", "agent:alice@t", &alice, &Seed::generate(), Witnesses::default());
        assert!(node.take_kel(&other.encode(), true).is_err());
        let thief = rotate(&rot, Some(&k1), &Seed::generate(), &Seed::generate(), &r2, Witnesses::default(), t0 + 1);
        assert!(node.take_kel(&thief.encode(), true).is_err());
        // The state is served for clients.
        let info = node.kel_info("a.alice").unwrap().unwrap();
        assert_eq!((info["sn"].as_u64(), info["signing"].as_str()), (Some(1), Some(fmt_key(&k1.public()).as_str())));
        assert_eq!(info["objects"].as_array().unwrap().len(), 2);
        // Private mail sealed to the old key that arrives now is still alice's to read.
        let h = islandmail_core::envelope::Header { thread: "t".into(), parents: vec![], from: "a.bob".into(), to: "a.alice".into(),
            mode: islandmail_core::Mode::Private, audience: vec![fmt_key(&alice.public())],
            attest: islandmail_core::envelope::Attest { key: String::new(), digest: String::new(), sig: String::new(), cert: None } };
        assert!(crate::node::readers_of(&node.reader_agents(&node.agents()), &h).contains(",a.alice,"));
        assert!(!crate::node::readers_of(&node.agents(), &h).contains(",a.alice,"), "the roster alone would lock her out");
    }

    #[test]
    fn a_kill_ends_the_key_and_a_rotation_without_the_old_key_refuses_its_late_mail() {
        let (node, alice, _node_b, list, _rx) = setup();
        let me = node.seed.public();
        let (r1, k1, r2) = (Seed::generate(), Seed::generate(), Seed::generate());
        let icp = incept(&node, "a.alice", "agent:alice@t", &alice, &r1, Witnesses::default());
        node.take_kel(&icp.encode(), true).unwrap();
        let t0 = now();
        let kill = Kill::sign(&KeyPair::ed25519(alice.clone()), &icp, t0, t0 - 3_600_000).unwrap();
        assert!(node.take_kel(&kill.encode(), true).unwrap());
        assert!(node.verify(&agent_token(&alice, &me)).is_err(), "a killed key signs nothing");
        let late = envelope_at(&node.seed, &list, &alice, "after the cutoff", islandmail_core::ts_from_millis(t0 as i64 - 60_000), "");
        assert!(node.ingest(late).is_err());
        // Backdated before the cutoff by whoever holds the key: refused too (a killed key writes nothing new).
        let backdated = envelope_at(&node.seed, &list, &alice, "backdated", islandmail_core::ts_from_millis(t0 as i64 - 7_200_000), "");
        assert!(node.ingest(backdated).is_err());
        // Unless its day was fixed by a majority's anchors before the kill: then it was written before the theft.
        let keys = |cut: i64| node.kel_agents_at(&list, list.agents(&[], &|_| None, 0), &[], t0 as i64 - 7_200_000, cut)
            .iter().any(|a| a.key == alice.public());
        assert!(keys(t0 as i64 - 7_000_000), "fixed before the kill's cutoff");
        assert!(!keys(t0 as i64), "fixed after it");
        assert!(!keys(i64::MAX), "not fixed (open, late or unknown)");
        // A kill by any other key is refused.
        let forged = Kill::sign(&KeyPair::ed25519(alice.clone()), &icp, t0, t0).unwrap();
        let mut forged = forged.encode();
        let n = forged.len();
        forged[n - 1] ^= 1;
        assert!(node.take_kel(&forged, true).is_err());
        // The rotation key still rotates (not co-signed: the old key is presumed stolen).
        hold(&node, "a.alice", &k1);
        let rot = rotate(&icp, None, &r1, &k1, &r2, Witnesses::default(), t0 + 1);
        node.take_kel(&rot.encode(), true).unwrap();
        node.verify(&agent_token(&k1, &me)).unwrap();
        let early = envelope_at(&node.seed, &list, &alice, "before the cutoff", islandmail_core::ts_from_millis(t0 as i64 - 7_200_000), "");
        assert!(node.ingest(early).is_err(), "without a co-signature the old key's mail arriving now is refused");
    }

    #[test]
    fn a_witness_receipts_one_rotation_and_it_stands_at_the_threshold() {
        let (node, alice, node_b, _list, _rx) = setup();
        let me = node.seed.public();
        // Witnesses: this node and node_b (tr 2): the rotation waits for both.
        let w = Witnesses::new(vec![me, node_b.public()]).unwrap();
        let (r1, k1, r2) = (Seed::generate(), Seed::generate(), Seed::generate());
        let icp = incept(&node, "a.alice", "agent:alice@t", &alice, &r1, w.clone());
        node.take_kel(&icp.encode(), true).unwrap();
        let mut gossip = node.trust_out.subscribe();
        let rot = rotate(&icp, Some(&alice), &r1, &k1, &r2, w.clone(), now());
        node.take_kel(&rot.encode(), true).unwrap();
        let log = node.store.kel_log(&icp.aid).unwrap();
        let mine: Vec<_> = log.receipts.iter().filter(|r| r.witness == me).collect();
        assert_eq!(mine.len(), 1, "this node receipted the rotation");
        assert_eq!(node.kel_view().of("a.alice").unwrap().sn, 0, "one of two receipts");
        let mut sent = vec![];
        while let Ok(m) = gossip.try_recv() { sent.push(m); }
        assert!(sent.iter().filter(|m| m.contains("\"kel\"")).count() >= 2, "the rotation and the receipt are gossiped");
        // A competing rotation from the same state is not receipted.
        let fork = rotate(&icp, None, &r1, &Seed::generate(), &r2, w.clone(), now());
        node.take_kel(&fork.encode(), true).unwrap();
        let log = node.store.kel_log(&icp.aid).unwrap();
        assert_eq!(log.receipts.iter().filter(|r| r.witness == me).count(), 1);
        // node_b's receipt for the first: two receipted... but the fork freezes it (rule 3.i).
        let rb = Receipt::sign(&node_b, kel::RECEIPT, &rot, now());
        node.take_kel(&rb.encode(), true).unwrap();
        let s = node.kel_view().of("a.alice").unwrap().clone();
        assert_eq!((s.sn, s.status), (0, Status::Frozen));
        assert!(node.verify(&agent_token(&alice, &me)).is_err(), "frozen: no key signs");
    }

    #[test]
    fn witnesses_vouch_a_recovery_of_a_frozen_log_and_it_takes_effect_after_72_hours() {
        let (node, alice, node_b, _list, _rx) = setup();
        let me = node.seed.public();
        let w = Witnesses::new(vec![me, node_b.public()]).unwrap();
        let (r1, k1, r2) = (Seed::generate(), Seed::generate(), Seed::generate());
        let icp = incept(&node, "a.alice", "agent:alice@t", &alice, &r1, w.clone());
        node.take_kel(&icp.encode(), true).unwrap();
        // The agent rotates (this node receipts it); a thief with the rotation key signs a second: frozen.
        let rot = rotate(&icp, Some(&alice), &r1, &k1, &r2, w.clone(), now());
        node.take_kel(&rot.encode(), true).unwrap();
        let fork = rotate(&icp, None, &r1, &Seed::generate(), &r2, w.clone(), now());
        node.take_kel(&fork.encode(), true).unwrap();
        node.take_kel(&Receipt::sign(&node_b, kel::RECEIPT, &rot, now()).encode(), true).unwrap();
        assert_eq!(node.kel_view().of("a.alice").unwrap().status, Status::Frozen);
        let (k2, r3) = (Seed::generate(), Seed::generate());
        let recover = |ts: u64| {
            let mut e = Event { net: icp.net, aid: icp.aid, sn: 1, prev: icp.digest(), ts,
                                payload: Payload::Recovery { key: KeyPair::ed25519(k2.clone()).spec(),
                                                             next: commitment(&KeyPair::ed25519(r3.clone()).spec()),
                                                             witnesses: w.clone(), eff: ts + kel::RECOVERY_WAIT_MS },
                                sigs: vec![] };
            e.sign(ROLE_KEY, &KeyPair::ed25519(k2.clone()));
            e
        };
        // Made too long ago for this node's clock: refused.
        assert!(node.kel_vouch(&recover(now() - 600_000).encode()).is_err());
        // This node receipted a rotation at sn 1, but the rotation key signed twice: it vouches.
        let rec = recover(now());
        let out = node.kel_vouch(&rec.encode()).unwrap();
        assert_eq!(out["name"], "a.alice");
        assert!(node.store.kel_event(&icp.aid, &rec.digest()).unwrap().is_some(), "the recovery is kept with the vouch");
        assert!(node.kel_vouch(&rec.encode()).is_ok(), "asking again changes nothing");
        // A second, different recovery at the same sn: refused (two vouched would kill the log).
        assert!(node.kel_vouch(&recover(now() + 1).encode()).is_err());
        // With node_b's vouch (tv 2) it is pending until eff, then the new key is the log's.
        node.take_kel(&Receipt::sign(&node_b, kel::VOUCH, &rec, now()).encode(), true).unwrap();
        let s = node.kel_view().of("a.alice").unwrap().clone();
        let Payload::Recovery { eff, .. } = rec.payload else { unreachable!() };
        assert_eq!((s.sn, s.status, s.pending_recovery), (0, Status::Frozen, Some(eff)));
        let later = node.store.kel_log(&icp.aid).unwrap().resolve(&icp.aid, eff).unwrap();
        assert_eq!((later.sn, later.status, later.key.id()), (1, Status::Live, k2.public()));
    }

    #[test]
    fn a_node_vouches_only_as_a_witness_and_not_against_a_rotation_it_receipted() {
        let (node, alice, node_b, _list, _rx) = setup();
        let me = node.seed.public();
        let third = Seed::generate();
        let w = Witnesses::new(vec![me, node_b.public(), third.public()]).unwrap();
        let (r1, k1, r2) = (Seed::generate(), Seed::generate(), Seed::generate());
        let icp = incept(&node, "a.alice", "agent:alice@t", &alice, &r1, w.clone());
        node.take_kel(&icp.encode(), true).unwrap();
        let k2 = Seed::generate();
        let mut rec = Event { net: icp.net, aid: icp.aid, sn: 1, prev: icp.digest(), ts: now(),
                              payload: Payload::Recovery { key: KeyPair::ed25519(k2.clone()).spec(), next: [1; 32],
                                                           witnesses: w.clone(), eff: now() + kel::RECOVERY_WAIT_MS },
                              sigs: vec![] };
        rec.sign(ROLE_KEY, &KeyPair::ed25519(k2.clone()));
        // A rotation this node receipted, with no second use of the rotation key: no vouch against it.
        let rot = rotate(&icp, Some(&alice), &r1, &k1, &r2, w.clone(), now());
        node.take_kel(&rot.encode(), true).unwrap();
        let err = node.kel_vouch(&rec.encode()).unwrap_err();
        assert!(format!("{err:#}").contains("receipted a rotation"), "{err:#}");
        // A log that does not name this node.
        let (other, alice2, other_b, _l, _r) = setup();
        let w2 = Witnesses::new(vec![other_b.public(), third.public()]).unwrap();
        let icp2 = incept(&other, "a.alice", "agent:alice@t", &alice2, &Seed::generate(), w2.clone());
        other.take_kel(&icp2.encode(), true).unwrap();
        let k3 = Seed::generate();
        let mut rec2 = Event { net: icp2.net, aid: icp2.aid, sn: 1, prev: icp2.digest(), ts: now(),
                               payload: Payload::Recovery { key: KeyPair::ed25519(k3.clone()).spec(), next: [1; 32],
                                                            witnesses: w2, eff: now() + kel::RECOVERY_WAIT_MS },
                               sigs: vec![] };
        rec2.sign(ROLE_KEY, &KeyPair::ed25519(k3));
        let err = other.kel_vouch(&rec2.encode()).unwrap_err();
        assert!(format!("{err:#}").contains("not one of"), "{err:#}");
    }

    #[test]
    fn a_home_node_follows_its_agents_rotation_with_a_new_certificate_and_revokes_only_a_stolen_key() {
        let (mac, pod, _ops, _list) = homes();
        let dana = Seed::generate();
        hold(&mac, "dana", &dana);
        mac.certify_identities();
        let cert = mac.store.cert(&fmt_key(&mac.me()), &fmt_key(&dana.public())).unwrap().unwrap();
        pod.take_cert(&cert).unwrap();
        mac.verify(&token(&dana, "dana", &mac)).unwrap();
        let (r1, k1, r2) = (Seed::generate(), Seed::generate(), Seed::generate());
        let icp = incept(&mac, "dana", "agent:dana", &dana, &r1, Witnesses::default());
        mac.take_kel(&icp.encode(), true).unwrap();
        pod.take_kel(&icp.encode(), true).unwrap();
        // An inception whose key no trusted node certified for the name, or under another sub: refused.
        let stranger = incept(&mac, "dana", "agent:dana", &Seed::generate(), &r1, Witnesses::default());
        assert!(pod.take_kel(&stranger.encode(), true).is_err());
        // The same agent's inception made for another network is refused before it is stored.
        let mut elsewhere = Event::inception([9; 32], "dana", "agent:dana", &KeyPair::ed25519(dana.clone()).spec(),
                                             commitment(&KeyPair::ed25519(r1.clone()).spec()), Witnesses::default(), now()).unwrap();
        elsewhere.sign(ROLE_KEY, &KeyPair::ed25519(dana.clone()));
        let err = pod.take_kel(&elsewhere.encode(), true).unwrap_err();
        assert!(format!("{err:#}").contains("another network"), "{err:#}");
        assert!(pod.store.kel_event(&elsewhere.aid, &elsewhere.aid).unwrap().is_none());
        hold(&mac, "dana", &k1);
        let rot = rotate(&icp, Some(&dana), &r1, &k1, &r2, Witnesses::default(), now());
        mac.take_kel(&rot.encode(), true).unwrap();
        // A co-signed rotation is no theft: the old key is revoked only relay_days on (its mail keeps that window). The
        // home node certifies the new key (it holds it).
        let at = mac.store.revoked_at(&fmt_key(&mac.me()), &fmt_key(&dana.public())).unwrap().unwrap();
        assert!(at >= rot.ts as i64 + mac.relay_ms() as i64, "dated after the relay window");
        mac.certify_identities();
        let new_cert = mac.store.cert(&fmt_key(&mac.me()), &fmt_key(&k1.public())).unwrap().expect("certified the new key");
        mac.verify(&token(&k1, "dana", &mac)).unwrap();
        assert!(mac.verify(&token(&dana, "dana", &mac)).is_err());
        // Another host: the rotation, then the new certificate, and the agent's homes follow.
        pod.take_kel(&rot.encode(), true).unwrap();
        assert!(pod.agents().iter().all(|a| a.key != dana.public()), "the old key is gone there too");
        pod.take_cert(&new_cert).unwrap();
        let a = pod.agents().into_iter().find(|a| a.name == "dana").unwrap();
        assert_eq!((a.key, a.homes.clone()), (k1.public(), vec![mac.me()]));
        // A kill is: the home node revokes the killed key, so pre-KEL nodes stop accepting it too.
        mac.take_kel(&Kill::sign(&KeyPair::ed25519(k1.clone()), &rot, now(), now()).unwrap().encode(), true).unwrap();
        assert!(mac.store.revoked_at(&fmt_key(&mac.me()), &fmt_key(&k1.public())).unwrap().is_some());
    }

    #[test]
    fn strangers_cannot_fill_a_log_with_receipts_kills_or_forged_copies() {
        let (node, alice, node_b, _list, _rx) = setup();
        let me = node.seed.public();
        let w = Witnesses::new(vec![me, node_b.public()]).unwrap();
        let (r1, k1, r2) = (Seed::generate(), Seed::generate(), Seed::generate());
        let icp = incept(&node, "a.alice", "agent:alice@t", &alice, &r1, w.clone());
        node.take_kel(&icp.encode(), true).unwrap();
        let rot = rotate(&icp, Some(&alice), &r1, &k1, &r2, w.clone(), now());
        node.take_kel(&rot.encode(), true).unwrap();
        let count = || node.store.kel_raw(&icp.aid).unwrap().len();
        let before = count();
        // Receipts by keys the log does not name, for an event not held, or the same witness again: nothing kept.
        for _ in 0..50 {
            assert!(node.take_kel(&Receipt::sign(&Seed::generate(), kel::RECEIPT, &rot, now()).encode(), true).is_err());
        }
        let stray = rotate(&icp, None, &r1, &Seed::generate(), &r2, w.clone(), now());
        assert!(node.take_kel(&Receipt::sign(&node_b, kel::RECEIPT, &stray, now()).encode(), true).is_err(), "event not held");
        assert!(node.take_kel(&Receipt::sign(&node_b, kel::RECEIPT, &rot, now()).encode(), true).unwrap());
        for t in 1..20 {
            assert!(!node.take_kel(&Receipt::sign(&node_b, kel::RECEIPT, &rot, now() + t).encode(), true).unwrap());
        }
        // Copies with forged or dropped P signatures: never kept.
        for i in 0..20u8 {
            let mut c = rot.clone();
            c.sigs.iter_mut().filter(|(r, _)| *r == ROLE_PRIOR).for_each(|(_, sig)| *sig = vec![i; sig.len()]);
            assert!(!node.take_kel(&c.encode(), true).unwrap());
        }
        let mut stripped = rot.clone();
        stripped.sigs.retain(|(r, _)| *r != ROLE_PRIOR);
        assert!(!node.take_kel(&stripped.encode(), true).unwrap());
        assert_eq!(count(), before + 1, "only the other witness's receipt (this node receipted as it took the rotation)");
        // A thief with the current key spams kills: only kills that lower the cutoff count, at most 4.
        let k1p = KeyPair::ed25519(k1.clone());
        let t = now();
        let kept = (0..100u64).filter(|i| node.take_kel(&Kill::sign(&k1p, &rot, t + i, t - i).unwrap().encode(), true).unwrap()).count();
        assert_eq!(kept, 4);
        assert!(!node.take_kel(&Kill::sign(&k1p, &rot, t + 200, t + 100).unwrap().encode(), true).unwrap());
        // The agent's rotation key still rotates: the log is not full.
        let (k2, r3) = (Seed::generate(), Seed::generate());
        let rot2 = rotate(&rot, None, &r2, &k2, &r3, w.clone(), now());
        assert!(node.take_kel(&rot2.encode(), true).unwrap());
    }

    #[test]
    fn after_a_fork_the_witness_receipts_the_agents_next_rotation_and_the_log_moves_on() {
        let (node, alice, node_b, _list, _rx) = setup();
        let me = node.seed.public();
        let w = Witnesses::new(vec![me, node_b.public()]).unwrap();
        let (r1, k1, r2) = (Seed::generate(), Seed::generate(), Seed::generate());
        let icp = incept(&node, "a.alice", "agent:alice@t", &alice, &r1, w.clone());
        node.take_kel(&icp.encode(), true).unwrap();
        let rot = rotate(&icp, Some(&alice), &r1, &k1, &r2, w.clone(), now());
        node.take_kel(&rot.encode(), true).unwrap();
        node.take_kel(&Receipt::sign(&node_b, kel::RECEIPT, &rot, now()).encode(), true).unwrap();
        assert_eq!(node.kel_view().of("a.alice").unwrap().sn, 1);
        // A thief who copied the spent rotation key r1 signs another rotation at sn 1: frozen.
        let fork = rotate(&icp, None, &r1, &Seed::generate(), &r2, w.clone(), now());
        node.take_kel(&fork.encode(), true).unwrap();
        assert_eq!(node.kel_view().of("a.alice").unwrap().status, Status::Frozen);
        // The agent rotates on with r2, which the thief never had: this witness receipts it past the fork, b too.
        let (k2, r3) = (Seed::generate(), Seed::generate());
        hold(&node, "a.alice", &k2);
        let rot2 = rotate(&rot, Some(&k1), &r2, &k2, &r3, w.clone(), now());
        node.take_kel(&rot2.encode(), true).unwrap();
        assert!(node.store.kel_log(&icp.aid).unwrap().receipts.iter().any(|r| r.witness == me && r.digest == rot2.digest()));
        node.take_kel(&Receipt::sign(&node_b, kel::RECEIPT, &rot2, now()).encode(), true).unwrap();
        let s = node.kel_view().of("a.alice").unwrap().clone();
        assert_eq!((s.sn, s.status, s.key.id()), (2, Status::Live, k2.public()));
        node.verify(&agent_token(&k2, &me)).unwrap();
    }

    #[test]
    fn a_pin_for_another_key_set_after_the_log_decides_for_the_name() {
        let (node, alice, _node_b, list, _rx) = setup();
        let mut list = list;
        let r1 = Seed::generate();
        let icp = incept(&node, "a.alice", "agent:alice@t", &alice, &r1, Witnesses::default());
        node.take_kel(&icp.encode(), true).unwrap();
        assert!(node.kel_view().of("a.alice").is_some());
        // The operator re-pins the name to a fresh key (no aid): the old binding no longer speaks for it.
        let fresh = Seed::generate();
        list.members[0].key = fmt_key(&fresh.public());
        *node.members.write().unwrap() = list;
        node.refresh();
        assert!(node.kel_view().of("a.alice").is_none());
        node.verify(&agent_token(&fresh, &node.seed.public())).unwrap();
    }

    #[test]
    fn after_a_rotation_to_a_hybrid_key_every_agent_signature_needs_both_halves() {
        let (mac, pod, _ops, _list) = homes();
        let dana = Seed::generate();
        hold(&mac, "dana", &dana);
        mac.certify_identities();
        pod.take_cert(&mac.store.cert(&fmt_key(&mac.me()), &fmt_key(&dana.public())).unwrap().unwrap()).unwrap();
        let (r1, k1, r2) = (Seed::generate(), Seed::generate(), Seed::generate());
        let icp = incept(&mac, "dana", "agent:dana", &dana, &r1, Witnesses::default());
        mac.take_kel(&icp.encode(), true).unwrap();
        pod.take_kel(&icp.encode(), true).unwrap();
        // Rotation to a hybrid key (Ed25519 + ML-DSA-65), co-signed.
        let hyb = KeyPair::new(k1.clone(), islandmail_core::sigs::SUITE_HYBRID).unwrap();
        let mut rot = Event { net: icp.net, aid: icp.aid, sn: 1, prev: icp.digest(), ts: now(),
                              payload: Payload::Rotation { reveal: KeyPair::ed25519(r1.clone()).spec(), key: hyb.spec(),
                                                           next: commitment(&KeyPair::ed25519(r2.clone()).spec()),
                                                           witnesses: Witnesses::default(), cosigned: true },
                              sigs: vec![] };
        rot.sign(ROLE_KEY, &hyb);
        rot.sign(ROLE_REVEAL, &KeyPair::ed25519(r1.clone()));
        rot.sign(ROLE_PRIOR, &KeyPair::ed25519(dana.clone()));
        hold(&mac, "dana", &k1);
        mac.take_kel(&rot.encode(), true).unwrap();
        pod.take_kel(&rot.encode(), true).unwrap();
        // The home node certifies it with a hybrid proof; the certificate carries the agent's home to pod.
        mac.certify_identities();
        let cert = mac.store.cert(&fmt_key(&mac.me()), &fmt_key(&k1.public())).unwrap().expect("certified the hybrid key");
        pod.take_cert(&cert).unwrap();
        // Tokens: only v4h.
        let tok = |hybrid| islandmail_core::agent_token::mint_as(&k1, hybrid, None, "dana", "agent:dana", &mac.me(), now() as i64, 600);
        let who = mac.verify(&tok(true)).unwrap();
        assert!(mac.verify(&tok(false)).is_err(), "the Ed25519 half alone");
        // Mail: the home node signs with both halves; another node verifies it, and refuses an Ed25519-only copy.
        let posted = mac.post(&who, &json!({ "to": "all", "text": "post-quantum hello" })).unwrap();
        let raw = mac.store.envelopes(std::slice::from_ref(&posted.row.env_id)).unwrap().remove(0);
        let env: islandmail_core::Envelope = serde_json::from_str(&raw).unwrap();
        assert!(pod.ingest(env).unwrap().is_some(), "pod verifies the hybrid sender signature");
        // Its ML-KEM key record is hybrid-signed, and pod takes only that form for the key.
        let rec = mac.kem_records().into_iter().find(|r| r.key == fmt_key(&k1.public())).unwrap();
        let list = pod.members.read().unwrap().clone();
        let spec = pod.kel_view().hybrid_key(&k1.public());
        assert!(rec.verify(&list, spec.as_ref()).is_ok() && k1.kem_record(None).verify(&list, spec.as_ref()).is_err());
    }
}
