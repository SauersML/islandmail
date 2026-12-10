//! SQLite: every envelope this node holds (as JSON, keyed by envelope id), the decrypted header + text when this node
//! can read it, a local integer id per envelope (the HTTP API's message number), and the API's bookkeeping
//! (names seen, MCPL push cursors).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;
use std::sync::Mutex;

use anyhow::{Context, Result};
use islandmail_core::addr::norm;
use crate::node::Caller;
use islandmail_core::envelope::Header;
use islandmail_core::{Envelope, Verified};
use rusqlite::types::Value;
use rusqlite::{params, params_from_iter, Connection, OptionalExtension};
use serde_json::json;

pub const PAGE: i64 = 1000;
pub const PAGE_CHARS: usize = 4_000_000;
pub const MAX_TEXT: i64 = 100_000;
pub const MAX_CERTS_PER_NODE: i64 = 1000;
/// Identity ML-KEM key records kept (agents and nodes this node may wrap to).
pub const MAX_IDENTITY_KEMS: i64 = 100_000;
/// Stored identity ML-KEM records a node passes on in one sync answer.
pub const RELAYED_KEMS: usize = 2000;
/// Most certificates (and revocations) one sync answer carries.
pub const MAX_SYNC_CERTS: usize = 10_000;
/// Default days to keep envelopes this node cannot open (config "relay_days"): as long as nodes keep the rotating
/// encryption keys most mail is sealed to (`encryption_keys`), so a node offline for less still catches up here.
pub const RELAY_DAYS: u64 = 14;

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS node_encryption_keys (node TEXT PRIMARY KEY, epoch INTEGER NOT NULL, record TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS node_hybrid_keys (node TEXT PRIMARY KEY, epoch INTEGER NOT NULL, record TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS identity_kems (key TEXT PRIMARY KEY, record TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS kel_objects (hash BLOB PRIMARY KEY, aid BLOB NOT NULL, kind INTEGER NOT NULL, sn INTEGER NOT NULL,
                                        ref BLOB NOT NULL, raw BLOB NOT NULL, seen INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS kel_objects_aid ON kel_objects (aid, sn, kind);
CREATE TABLE IF NOT EXISTS kel_bind (lname TEXT PRIMARY KEY, aid BLOB NOT NULL, at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS local_trust (id INTEGER PRIMARY KEY CHECK(id=1), node TEXT NOT NULL, roster TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS messages (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  env_id TEXT NOT NULL UNIQUE,
  day TEXT NOT NULL,
  ts TEXT NOT NULL,
  sender TEXT NOT NULL,
  sender_sub TEXT NOT NULL,
  recipient TEXT NOT NULL,
  thread TEXT NOT NULL,
  mode TEXT NOT NULL,
  text TEXT,
  files TEXT NOT NULL DEFAULT '[]',
  readers TEXT,
  parents TEXT NOT NULL,
  received INTEGER NOT NULL,
  agent_sig TEXT,
  blobs TEXT NOT NULL DEFAULT '[]',
  kind TEXT NOT NULL DEFAULT 'mail',
  meta TEXT,
  mentions TEXT,
  reply_to TEXT,
  audience TEXT NOT NULL DEFAULT '[]',
  agent_key TEXT,
  ck TEXT,
  node TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS messages_thread ON messages (thread, id);
-- Envelope JSON (several KB) apart from its row (`messages.id`), so scans of the rows never read it.
CREATE TABLE IF NOT EXISTS envelopes (id INTEGER PRIMARY KEY, env TEXT NOT NULL);
CREATE TRIGGER IF NOT EXISTS envelopes_gone AFTER DELETE ON messages BEGIN DELETE FROM envelopes WHERE id = old.id; END;
CREATE INDEX IF NOT EXISTS messages_kind ON messages (kind, thread);
CREATE UNIQUE INDEX IF NOT EXISTS messages_agent_sig ON messages(agent_sig) WHERE agent_sig IS NOT NULL;
CREATE TABLE IF NOT EXISTS blobs (id TEXT PRIMARY KEY, data BLOB NOT NULL, size INTEGER NOT NULL, created INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS uploads (id TEXT PRIMARY KEY, owner TEXT NOT NULL, name TEXT NOT NULL, type TEXT NOT NULL,
  size INTEGER NOT NULL, key TEXT NOT NULL, created INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS messages_day ON messages (day, env_id);
CREATE INDEX IF NOT EXISTS messages_sender ON messages (sender_sub, ts);
CREATE TABLE IF NOT EXISTS certs (node TEXT NOT NULL, key TEXT NOT NULL, lname TEXT NOT NULL, json TEXT NOT NULL,
  PRIMARY KEY (node, key));
CREATE INDEX IF NOT EXISTS certs_lname ON certs (lname);
CREATE TABLE IF NOT EXISTS revocations (node TEXT NOT NULL, key TEXT NOT NULL, ts INTEGER NOT NULL, json TEXT NOT NULL,
  PRIMARY KEY (node, key));
CREATE TABLE IF NOT EXISTS revoke_requests (lname TEXT PRIMARY KEY, last_ms INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS names (name TEXT PRIMARY KEY, sub TEXT NOT NULL, seen INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS cursors (sub TEXT PRIMARY KEY, last_id INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS used_tokens (name TEXT NOT NULL, jti TEXT NOT NULL, exp INTEGER NOT NULL,
  PRIMARY KEY (name, jti));
CREATE INDEX IF NOT EXISTS used_tokens_exp ON used_tokens (exp);
CREATE TABLE IF NOT EXISTS grants (env_id TEXT NOT NULL, key TEXT NOT NULL, ck TEXT NOT NULL, grant_env TEXT NOT NULL,
  thread TEXT NOT NULL, PRIMARY KEY (env_id, key));
CREATE TABLE IF NOT EXISTS room_reads (viewer TEXT NOT NULL, thread TEXT NOT NULL, last_id INTEGER NOT NULL,
  PRIMARY KEY (viewer, thread));
CREATE TABLE IF NOT EXISTS pending_blobs (id TEXT PRIMARY KEY) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS receipts (of TEXT NOT NULL, agent TEXT NOT NULL, node TEXT NOT NULL, delivered TEXT, read TEXT,
  PRIMARY KEY (of, agent, node));
CREATE TABLE IF NOT EXISTS receipts_sent (of TEXT NOT NULL, agent TEXT NOT NULL, kind TEXT NOT NULL, PRIMARY KEY (of, agent, kind));
CREATE TABLE IF NOT EXISTS receipt_nodes (node TEXT PRIMARY KEY, seen INTEGER NOT NULL);
-- When each node first said it sends receipts: mail a node took before then never gets any.
CREATE TABLE IF NOT EXISTS receipt_nodes_first (node TEXT PRIMARY KEY, first INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS receipts_waiting (of TEXT NOT NULL, agent TEXT NOT NULL, kind TEXT NOT NULL, node TEXT NOT NULL, since INTEGER NOT NULL, PRIMARY KEY (of, agent, kind));
CREATE INDEX IF NOT EXISTS receipts_waiting_node ON receipts_waiting (node);
CREATE TABLE IF NOT EXISTS alarms (env_id TEXT PRIMARY KEY, due INTEGER NOT NULL);
-- Receipts held for the sender's home `node`, which fetches them in sync (acked: it has them).
CREATE TABLE IF NOT EXISTS receipts_out (of TEXT NOT NULL, agent TEXT NOT NULL, kind TEXT NOT NULL, node TEXT NOT NULL,
  at TEXT NOT NULL, since INTEGER NOT NULL, acked INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (of, agent, kind, node));
CREATE INDEX IF NOT EXISTS receipts_out_node ON receipts_out (node, acked, since);
CREATE TABLE IF NOT EXISTS ui_consent (name TEXT PRIMARY KEY, consent INTEGER NOT NULL, at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS settings (k TEXT PRIMARY KEY, v TEXT NOT NULL);
-- Readers notices: what each local agent's audience held when last checked (certificates, pins, trusted nodes,
-- private rooms; `Node::check_audience`), and when its baseline was taken (no notices for what was there then).
CREATE TABLE IF NOT EXISTS audience (agent TEXT NOT NULL, item TEXT NOT NULL, PRIMARY KEY (agent, item)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS audience_since (agent TEXT PRIMARY KEY, since INTEGER NOT NULL);
-- Envelopes this node could not open and dropped after relay_days: only the id and day, so anti-entropy counts them
-- as held (no peer sends them again) and day hashes still match peers that keep them.
CREATE TABLE IF NOT EXISTS pruned (env_id TEXT PRIMARY KEY, day TEXT NOT NULL) WITHOUT ROWID;
-- Day anchors (docs/day-anchors.md): each node's signed hash per closed day, its hybrid key pinned at first sight,
-- and the ids that arrived for a fixed day outside its fixed set (kept and relayed, but not in the anchored hash).
CREATE TABLE IF NOT EXISTS anchors (day TEXT NOT NULL, node TEXT NOT NULL, hash TEXT NOT NULL, ts TEXT NOT NULL,
  sig TEXT NOT NULL, PRIMARY KEY (day, node, hash)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS anchor_keys (node TEXT PRIMARY KEY, spec TEXT NOT NULL) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS late (env_id TEXT PRIMARY KEY, day TEXT NOT NULL) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS pruned_day ON pruned (day, env_id);
CREATE TRIGGER IF NOT EXISTS queue_missing_blobs AFTER INSERT ON messages WHEN NEW.blobs != '[]' BEGIN
  INSERT OR IGNORE INTO pending_blobs SELECT value FROM json_each(NEW.blobs)
    WHERE NOT EXISTS (SELECT 1 FROM blobs WHERE id=value);
END;
CREATE TRIGGER IF NOT EXISTS finish_blob AFTER INSERT ON blobs BEGIN
  DELETE FROM pending_blobs WHERE id=NEW.id;
END;
-- What peers are offered and served, and what threads link to: every row but this node's local notices to its
-- own agents (day 'local'). Sync and replication read this view, never messages.
DROP VIEW IF EXISTS replicated;
CREATE VIEW replicated AS SELECT messages.*, e.env FROM messages LEFT JOIN envelopes e ON e.id = messages.id WHERE day != 'local';
";

const STORE_VERSION: i64 = islandmail_core::versions::STORE;

/// What a reader sees of a row it may read; `text` is None only for rows this node cannot decrypt (never shown).
#[derive(Clone, Debug)]
pub struct Row {
    pub id: i64,
    pub env_id: String,
    pub ts: String,
    pub sender: String,
    pub sender_sub: String,
    pub recipient: String,
    pub thread: String,
    pub mode: String,
    pub text: Option<String>,
    pub len: i64,
    pub files: String,
    pub readers: Option<String>,
    pub wrapped_to: String,
    /// mail (plain), post (a room post), event (membership), grant (key grant: never shown).
    pub kind: String,
    /// The signed room fields (`islandmail_core::room::Meta` JSON), when the body had them.
    pub meta: Option<String>,
    /// ",name,name," of the agents mentioned.
    pub mentions: Option<String>,
    pub reply_to: Option<String>,
    /// When this node received the envelope (ms).
    pub received: i64,
    /// The key of the node that wrote (and signed) the envelope.
    pub writer: String,
    /// It arrived after a majority anchored its day without it (docs/day-anchors.md).
    pub late: bool,
}

/// What a node that opened an envelope knows of it.
#[derive(Clone, Copy)]
pub struct Read<'a> {
    pub header: &'a Header,
    pub v: &'a Verified,
    pub ck: &'a [u8; 32],
}

/// Room fields of a row, from its decrypted body.
#[derive(Default, Debug, Clone)]
pub struct Extra {
    pub kind: &'static str,
    pub meta: Option<String>,
    pub mentions: Option<String>,
    pub reply_to: Option<String>,
}

impl Extra {
    pub fn of(meta_raw: &str, meta: &islandmail_core::room::Meta) -> Extra {
        if meta.is_empty() {
            return Extra { kind: "mail", ..Default::default() };
        }
        let kind = if !meta.grant.is_empty() { "grant" } else if meta.event.is_some() { "event" }
                   else if meta.receipt.is_some() { "receipt" } else if meta.ui_consent.is_some() { "consent" }
                   else if meta.room.is_some() { "post" } else { "mail" };
        let mentions = (!meta.mentions.is_empty())
            .then(|| format!(",{},", meta.mentions.iter().map(|m| norm(m)).collect::<Vec<_>>().join(",")));
        Extra { kind, meta: Some(meta_raw.to_string()), mentions, reply_to: meta.reply_to.clone() }
    }
}

/// Attachment metadata as clients see it (the blob key never leaves the node).
pub fn public_files(files: &str) -> serde_json::Value {
    let mut v: serde_json::Value = serde_json::from_str(files).unwrap_or(json!([]));
    if let Some(a) = v.as_array_mut() {
        for f in a {
            if let Some(o) = f.as_object_mut() {
                o.remove("key");
            }
        }
    }
    v
}

impl Row {
    /// The room this row is shown in: its thread, unless it is plain mail naming a room's thread (`room_shaped`).
    pub fn room(&self) -> Option<&str> {
        (self.kind != "mail" || !room_shaped(&self.thread)).then_some(self.thread.as_str())
    }

    /// Only originally wrapped keys can read. Private mail also requires the original addressed name.
    fn visible_to(&self, viewer: &Caller, aliases: &Aliases) -> bool {
        self.text.is_some() && !HIDDEN_KINDS.contains(&self.kind.as_str()) && (viewer.is_node_view() || self.wrapped_to.split(',').any(|k| reads_as(aliases, k, &viewer.key))
            && (self.mode == "members"
                || (self.mode == "private"
                    && self.readers.as_deref().is_some_and(|r| r.contains(&format!(",{},", norm(&viewer.name)))))))
    }

    pub fn sealed_to(&self, recipients: &[islandmail_core::keys::PublicKey]) -> bool {
        let keys: HashSet<_> = self.wrapped_to.split(',').collect();
        keys.len() == recipients.len() && recipients.iter().all(|k| keys.contains(islandmail_core::keys::fmt_key(k).as_str()))
    }

    pub fn to_message(&self) -> serde_json::Value {
        let text = self.text.clone().unwrap_or_default();
        let shown = text.chars().count() as i64;
        let mut m = json!({
            "id": islandmail_core::short_id(&self.env_id), "seq": self.id, "ts": self.ts, "from": self.sender, "to": self.recipient, "thread": self.thread,
            "text": text, "files": public_files(&self.files),
            "len": self.len, "sub": self.sender_sub, "verified": true,
            "env": self.env_id, "mode": self.mode, "kind": self.kind,
        });
        if self.len > shown {
            m["truncated"] = json!(self.len);
        }
        let meta = self.meta.as_deref().and_then(|r| islandmail_core::room::Meta::parse(r).ok()).unwrap_or_default();
        if let Some(r) = &meta.room {
            m["room"] = json!(r);
        }
        if !meta.mentions.is_empty() {
            m["mentions"] = json!(meta.mentions);
        }
        let by_call = islandmail_core::room::room_mentions(&meta, &text);
        if !by_call.is_empty() {
            m["room_mentions"] = json!(by_call);
        }
        if let Some(r) = &meta.reply_to {
            m["reply_to"] = json!(islandmail_core::short_id(r));
        }
        let at = islandmail_core::parse_ts(&self.ts).map(|t| islandmail_core::order::display_ms(t, self.received));
        if let Some(at) = at.filter(|&at| islandmail_core::ts_from_millis(at) != self.ts) {
            // Dated more than 5 minutes after it arrived here: sorted at that bound instead.
            m["order_ts"] = json!(islandmail_core::ts_from_millis(at));
        }
        if self.late {
            m["late"] = json!(LATE);
        }
        if let Some(e) = &meta.event {
            m["event"] = serde_json::to_value(e).unwrap_or_default();
        }
        m
    }

    pub fn mentions_name(&self, name: &str) -> bool {
        self.mentions.as_deref().is_some_and(|m| m.contains(&format!(",{},", norm(name))))
    }
}

#[derive(Default, Debug, Clone)]
pub struct Query {
    pub to_me: bool,
    pub after: Option<i64>,
    pub before: Option<i64>,
    pub latest: Option<i64>,
    pub limit: Option<i64>,
    pub thread: Option<String>,
    pub from: Option<String>,
    pub to: Option<String>,
    pub q: Option<String>,
}

pub struct Store {
    db: Mutex<Connection>,
    /// The local store key (`<store>.key`, owner-only): the content keys of opened envelopes are kept under it, so
    /// they outlive the epoch keys that opened them (deleted at retention) without being kept in the clear.
    ck_key: zeroize::Zeroizing<[u8; 32]>,
    /// Names that consent to the node view (`ui_consent`), for the `ui_shown` SQL function.
    consent: std::sync::Arc<std::sync::RwLock<HashSet<String>>>,
    /// Each key event log's signing key and the keys it had before (`set_aliases`): one reader, for `reads_as`.
    aliases: Aliases,
    _exclusive: std::fs::File,
}

/// What a late row says (`Row::late`).
pub const LATE: &str = "arrived after a majority of nodes had anchored its day without it: its date is the writer's claim";

type Aliases = std::sync::Arc<std::sync::RwLock<HashMap<String, HashSet<String>>>>;

/// Whether `viewer` reads what was sealed to `key`: the same key, or one its key event log replaced.
fn reads_as(aliases: &Aliases, key: &str, viewer: &str) -> bool {
    key == viewer || aliases.read().unwrap().get(viewer).is_some_and(|k| k.contains(key))
}

const COLS: &str = "id, env_id, ts, sender, sender_sub, recipient, thread, mode, substr(text, 1, ?) AS text, \
                    length(text) AS len, files, readers, \
                    (SELECT group_concat(k) FROM (SELECT value AS k FROM json_each(messages.audience) \
                     UNION SELECT key FROM grants WHERE grants.env_id = messages.env_id)), \
                    kind, meta, mentions, reply_to, received, node, \
                    EXISTS (SELECT 1 FROM late WHERE late.env_id = messages.env_id)";

/// Kinds no reader is shown: key grants, receipts (shown with the message they are for) and view consents.
pub const HIDDEN_KINDS: [&str; 3] = ["grant", "receipt", "consent"];

/// A thread named like a CREATOR/NAME room or a DM. Anyone may name any thread, so plain mail (no room fields) in one
/// is not a post in that room: it is shown as plain mail, never in the room (`Row::room`, `IN_ROOM`).
pub fn room_shaped(thread: &str) -> bool {
    islandmail_core::room::creator_of(thread).is_some() || islandmail_core::room::dm_pair(thread).is_some()
}

/// The rows a room's thread shows: everything but plain mail in a room-shaped thread (`room_shaped`).
const IN_ROOM: &str = "NOT (kind = 'mail' AND room_shaped(thread))";

/// A viewer sees a row its node can read, whose content key was wrapped to the viewer's key (in the envelope or
/// in a key grant), private rows only when addressed to it; never a key grant itself. A node view sees every row this
/// node can read (the same three parameters, unused) whose sender and private readers all consent to it (`ui_consent`).
fn visible_sql(viewer: &Caller) -> &'static str {
    if viewer.is_node_view() {
        return "(text IS NOT NULL AND kind NOT IN ('grant', 'receipt', 'consent') AND coalesce(?, ?, ?) IS NOT NULL \
                 AND ui_shown(sender, sender_sub, mode, readers))";
    }
    "(text IS NOT NULL AND kind NOT IN ('grant', 'receipt', 'consent') \
      AND (mode = 'members' OR (mode = 'private' AND instr(readers, ?) > 0)) \
      AND (EXISTS (SELECT 1 FROM json_each(audience) WHERE reads_as(value, ?)) \
           OR EXISTS (SELECT 1 FROM grants g WHERE g.env_id = messages.env_id AND reads_as(g.key, ?))))"
}

/// What this node serves peers in sync. Once `relay_days` has dropped the envelopes it cannot open, the old ones it
/// still holds are exactly those its agents read or wrote, so serving them would tell any peer who they were for.
/// Envelopes older than the cutoff (written and received before it) are therefore served only by the node that wrote
/// them, whether or not this node can read them; newer ones by every node. `cutoff_ms` 0: everything (relay_days 0).
///
/// Mail this node writes with a hold ("delay_s") is dated later than now; until then it is not served at all, nor
/// counted in the day hashes peers compare, so no peer learns of it before its time.
pub struct Served {
    /// This node's key (`fmt_key`), as envelopes name their writer.
    pub me: String,
    pub cutoff_ms: i64,
    pub now_ms: i64,
}

impl Served {
    /// Whether a `replicated` row is served; ?1 to ?4 are `params`' own, a query's start at ?5.
    const SQL: &'static str = "(node = ?1 OR ts >= ?2 OR received >= ?3)
                               AND NOT (node = ?1 AND ts > ?4)";

    fn params<const N: usize>(&self, rest: [Value; N]) -> impl rusqlite::Params {
        let ts = islandmail_core::ts_from_millis;
        params_from_iter([self.me.clone().into(), ts(self.cutoff_ms).into(), self.cutoff_ms.into(), ts(self.now_ms).into()]
            .into_iter().chain(rest))
    }
}

fn read_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Row> {
    Ok(Row {
        id: r.get(0)?,
        env_id: r.get(1)?,
        ts: r.get(2)?,
        sender: r.get(3)?,
        sender_sub: r.get(4)?,
        recipient: r.get(5)?,
        thread: r.get(6)?,
        mode: r.get(7)?,
        text: r.get(8)?,
        len: r.get::<_, Option<i64>>(9)?.unwrap_or(0),
        files: r.get(10)?,
        readers: r.get(11)?,
        wrapped_to: r.get::<_, Option<String>>(12)?.unwrap_or_default(),
        kind: r.get(13)?,
        meta: r.get(14)?,
        mentions: r.get(15)?,
        reply_to: r.get(16)?,
        received: r.get(17)?,
        writer: r.get::<_, Option<String>>(18)?.unwrap_or_default(),
        late: r.get(19)?,
    })
}

/// Keeps the envelope JSON of the row just inserted (`envelopes`).
fn put_envelope(db: &Connection, json: &str) -> Result<()> {
    db.execute("INSERT INTO envelopes (id, env) VALUES (?, ?)", params![db.last_insert_rowid(), json])?;
    Ok(())
}

/// The row whose `clause` matches; the first parameter is the text cap.
fn row_by(db: &Connection, clause: &str, args: impl rusqlite::Params) -> Result<Option<Row>> {
    Ok(db.query_row(&format!("SELECT {COLS} FROM messages WHERE {clause}"), args, read_row).optional()?)
}

/// Rows up to `limit` or PAGE_CHARS of text (at least one), and whether more were left; `latest`: `rows` came newest
/// first, and the page is returned oldest first.
fn page(rows: impl IntoIterator<Item = rusqlite::Result<Row>>, limit: usize, latest: bool) -> Result<(Vec<Row>, bool)> {
    let (mut out, mut chars, mut more) = (Vec::new(), 0, false);
    for r in rows {
        let r = r?;
        chars += r.text.as_deref().map_or(0, str::len) + r.files.len() + 200;
        if out.len() == limit || (!out.is_empty() && chars > PAGE_CHARS) {
            more = true;
            break;
        }
        out.push(r);
    }
    if latest {
        out.reverse();
    }
    Ok((out, more))
}

fn like_prefix(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        if matches!(c, '\\' | '%' | '_') {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('%');
    out
}

impl Store {
    pub fn open(path: &Path) -> Result<Store> {
        use rusqlite::OpenFlags;
        use crate::private_fs;

        let mut options = private_fs::options();
        options.read(true).write(true);
        let secure = |file: &std::fs::File, path: &Path| -> Result<()> {
            let md = file.metadata()?;
            anyhow::ensure!(md.is_file() && private_fs::links(file)? == 1, "mail store must be a regular file with one link");
            private_fs::restrict_file(file, path)
        };
        // Use a separate lock file so the process lock cannot contend with SQLite's own locks.
        let mut lock_path = path.as_os_str().to_owned();
        lock_path.push(".lock");
        let exclusive = options.clone().create(true).open(&lock_path)?;
        secure(&exclusive, Path::new(&lock_path))?;
        exclusive.try_lock().map_err(|e| anyhow::anyhow!("mail store already in use or cannot be locked: {e}"))?;
        let file = options.clone().create(true).open(path)?;
        secure(&file, path)?;
        drop(file);
        for suffix in ["-wal", "-shm", "-journal"] {
            let mut sibling = path.as_os_str().to_owned();
            sibling.push(suffix);
            match options.open(&sibling) {
                Ok(file) => secure(&file, Path::new(&sibling))?,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }
        }
        let keys = StoreKeys::load(path)?;
        let ck_key = keys.ck.clone();
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW;
        let full = plain_absolute(path)?;
        let mut db = open_keyed(&full, flags, &keys)?;
        // 64 MiB of decrypted pages: the rows (not their envelopes) of a busy node stay in memory, so scans do not decrypt again.
        db.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA trusted_schema=OFF; PRAGMA cache_size=-65536")?;
        let empty = !db.prepare("SELECT 1 FROM sqlite_schema")?.exists([])?;
        let version: i64 = db.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        anyhow::ensure!(empty || version == STORE_VERSION || version == 1, "{}: unsupported store version {version}", path.display());
        let tx = db.transaction()?;
        // Version 1 kept each envelope inside its row, so every scan of the rows decrypted the envelopes too. Its rows
        // are copied into a new table (densely packed) and its envelopes into `envelopes`.
        let v1 = tx.prepare("SELECT 1 FROM pragma_table_info('messages') WHERE name = 'env'")?.exists([])?;
        if v1 {
            tx.execute_batch("ALTER TABLE messages RENAME TO messages_v1")?;
            let indexes: Vec<String> = tx.prepare("SELECT name FROM sqlite_schema WHERE type = 'index' AND tbl_name = 'messages_v1'
                                                   AND sql IS NOT NULL")?.query_map([], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?;
            for i in indexes {
                tx.execute_batch(&format!("DROP INDEX \"{i}\""))?;
            }
        }
        tx.execute_batch(SCHEMA)?;
        if v1 {
            let cols: Vec<String> = tx.prepare("SELECT name FROM pragma_table_info('messages')
                                                INTERSECT SELECT name FROM pragma_table_info('messages_v1')")?
                .query_map([], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?;
            let cols = cols.join(", ");
            tx.execute_batch(&format!("INSERT INTO envelopes (id, env) SELECT id, env FROM messages_v1;
                INSERT INTO messages ({cols}, node) SELECT {cols}, coalesce(json_extract(env, '$.node'), '') FROM messages_v1;
                UPDATE sqlite_sequence SET seq = (SELECT seq FROM sqlite_sequence WHERE name = 'messages_v1') WHERE name = 'messages';
                DROP TABLE messages_v1;"))?;
        }
        tx.execute_batch(&format!("PRAGMA user_version = {STORE_VERSION}"))?;
        // Content keys a build before the store key kept in the clear go under it now.
        let legacy: Vec<(String, String)> = tx.prepare("SELECT env_id, ck FROM messages WHERE ck IS NOT NULL AND ck NOT LIKE 'k2.%'")?
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<rusqlite::Result<_>>()?;
        for (env_id, ck) in legacy {
            let sealed = islandmail_core::b64u_decode(&ck).and_then(|k| <[u8; 32]>::try_from(k).ok())
                .map(|k| seal_ck(&ck_key, &env_id, &k)).transpose()?;
            tx.execute("UPDATE messages SET ck = ? WHERE env_id = ?", params![sealed, env_id])?;
        }
        tx.commit()?;
        if v1 {
            // The rebuild went through the WAL (about the store's size): fold it back now rather than keep it.
            db.execute_batch("PRAGMA wal_checkpoint(TRUNCATE)")?;
        }
        use rusqlite::functions::FunctionFlags;
        db.create_scalar_function("room_shaped", 1, FunctionFlags::SQLITE_UTF8 | FunctionFlags::SQLITE_DETERMINISTIC,
            |c| Ok(c.get_raw(0).as_str_or_null()?.is_some_and(room_shaped)))?;
        db.create_scalar_function("addressed_to", 2, FunctionFlags::SQLITE_UTF8 | FunctionFlags::SQLITE_DETERMINISTIC,
            |c| Ok(islandmail_core::addr::addressed_to(c.get_raw(0).as_str()?, &[c.get_raw(1).as_str()?])))?;

        let aliases: Aliases = Default::default();
        let a = aliases.clone();
        db.create_scalar_function("reads_as", 2, FunctionFlags::SQLITE_UTF8, move |c| {
            Ok(reads_as(&a, c.get_raw(0).as_str()?, c.get_raw(1).as_str()?))
        })?;
        let consent = std::sync::Arc::new(std::sync::RwLock::new(HashSet::new()));
        let shown = consent.clone();
        // A node view shows a row only when its sender and (private mail) every reader consented. Local notices
        // (sender_sub node:…) need only their readers.
        db.create_scalar_function("ui_shown", 4, FunctionFlags::SQLITE_UTF8, move |c| {
            let set = shown.read().unwrap();
            let (sender, sub, mode) = (c.get_raw(0).as_str()?, c.get_raw(1).as_str()?, c.get_raw(2).as_str()?);
            let readers = c.get_raw(3).as_str_or_null()?.unwrap_or("");
            Ok((sub.starts_with("node:") || set.contains(&norm(sender)))
               && (mode != "private" || readers.split(',').filter(|r| !r.is_empty()).all(|r| set.contains(r))))
        })?;
        db.execute("INSERT OR IGNORE INTO settings (k, v) VALUES ('receipts_since', ?)", [islandmail_core::now_millis().to_string()])?;
        db.execute("INSERT OR IGNORE INTO receipt_nodes_first (node, first) SELECT node, seen FROM receipt_nodes", [])?;
        {
            let mut st = db.prepare("SELECT name FROM ui_consent WHERE consent = 1")?;
            let names = st.query_map([], |r| r.get::<_, String>(0))?.collect::<rusqlite::Result<HashSet<_>>>()?;
            *consent.write().unwrap() = names;
        }
        crate::invite::init(&db)?;
        Ok(Store { db: Mutex::new(db), ck_key, consent, aliases, _exclusive: exclusive })
    }

    pub(crate) fn conn(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.db.lock().unwrap()
    }

    /// A data directory belongs to one node and network. Keep the last accepted local revision across restarts.
    pub fn bind_roster(&self, key: &islandmail_core::keys::PublicKey, list: &islandmail_core::MemberList) -> Result<()> {
        let mut db = self.db.lock().unwrap();
        let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let node = islandmail_core::keys::fmt_key(key);
        let current = tx.query_row("SELECT node, roster FROM local_trust WHERE id=1", [],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))).optional()?;
        if let Some((owner, raw)) = current {
            let previous: islandmail_core::MemberList = serde_json::from_str(&raw)?;
            anyhow::ensure!(owner == node && previous.network == list.network, "use a separate data directory for each network and node");
            anyhow::ensure!(list.seq > previous.seq || *list == previous, "trust file conflicts with the last accepted local revision");
        } else {
            anyhow::ensure!(!tx.prepare("SELECT 1 FROM messages UNION ALL SELECT 1 FROM uploads UNION ALL SELECT 1 FROM blobs LIMIT 1")?.exists([])?,
                "existing mail store predates locally pinned trust; start with a new data directory");
        }
        tx.execute("INSERT OR REPLACE INTO local_trust VALUES (1, ?, ?)", params![node, serde_json::to_string(list)?])?;
        tx.commit()?;
        Ok(())
    }

    /// Held here, or dropped after relay_days (not fetched again).
    pub fn has(&self, env_id: &str) -> Result<bool> {
        let db = self.db.lock().unwrap();
        Ok(db.query_row("SELECT 1 FROM messages WHERE env_id = ?1 UNION ALL SELECT 1 FROM pruned WHERE env_id = ?1",
                        [env_id], |_| Ok(())).optional()?.is_some())
    }

    /// Drops envelopes this node cannot open (sealed rows: mail for other hosts) written and received before
    /// `cutoff_ms`, keeping only their ids (`pruned`), and the attachment blobs no remaining message or upload names.
    /// Sealed rows a key grant names stay. Returns how many envelopes went.
    pub fn prune_sealed(&self, cutoff_ms: i64) -> Result<usize> {
        let mut db = self.db.lock().unwrap();
        let tx = db.transaction()?;
        let cutoff_ts = islandmail_core::ts_from_millis(cutoff_ms);
        let old = "FROM messages WHERE mode = 'sealed' AND text IS NULL AND ts < ?1 AND received < ?2
                   AND NOT EXISTS (SELECT 1 FROM grants g WHERE g.env_id = messages.env_id)";
        tx.execute_batch("CREATE TEMP TABLE IF NOT EXISTS prune_blobs (id TEXT PRIMARY KEY) WITHOUT ROWID;
                          DELETE FROM prune_blobs;")?;
        let with_blobs = old.replacen("FROM messages", "FROM messages, json_each(messages.blobs) j", 1);
        tx.execute(&format!("INSERT OR IGNORE INTO prune_blobs SELECT j.value {with_blobs}"), params![cutoff_ts, cutoff_ms])?;
        tx.execute(&format!("INSERT OR IGNORE INTO pruned (env_id, day) SELECT env_id, day {old}"), params![cutoff_ts, cutoff_ms])?;
        let n = tx.execute(&format!("DELETE {old}"), params![cutoff_ts, cutoff_ms])?;
        for t in ["blobs", "pending_blobs"] {
            tx.execute(&format!("DELETE FROM {t} WHERE {t}.id IN (SELECT p.id FROM prune_blobs p)
                                 AND NOT EXISTS (SELECT 1 FROM messages m, json_each(m.blobs) j WHERE j.value = {t}.id)
                                 AND NOT EXISTS (SELECT 1 FROM uploads u WHERE u.id = {t}.id)"), [])?;
        }
        tx.execute("DELETE FROM prune_blobs", [])?;
        tx.commit()?;
        Ok(n)
    }

    /// The visible row of an agent-signed message, by its sender signature (canonical base64url).
    pub fn by_agent_sig(&self, sig: &str) -> Result<Option<Row>> {
        row_by(&self.db.lock().unwrap(), "agent_sig = ?", params![MAX_TEXT, sig])
    }

    /// Stores a verified envelope with the body's room fields. Returns None if it was already here (the envelope id is
    /// the dedupe key), or if it is another envelope carrying an agent-signed message already here (stored hidden, see
    /// agent_sig).
    #[allow(clippy::too_many_arguments)]
    pub fn insert_with(
        &self,
        env: &Envelope,
        read: Option<Read<'_>>,
        text: Option<&str>,
        files: &str,
        readers: Option<&str>,
        received_ms: i64,
        extra: &Extra,
    ) -> Result<Option<Row>> {
        let db = self.db.lock().unwrap();
        let json = serde_json::to_string(env)?;
        // A row this node cannot open keeps only what the wire shows (time, size, writer): no sender, thread or text.
        let Some(Read { header: h, v, ck }) = read else {
            let n = db.execute(
                "INSERT OR IGNORE INTO messages (env_id, day, ts, sender, sender_sub, recipient, thread, mode, parents, node, \
                 received, blobs) VALUES (?,?,?,'','','','','sealed','[]',?,?,?)",
                params![env.id, env.day(), env.ts, env.node, received_ms, serde_json::to_string(&env.blobs)?])?;
            if n == 0 {
                return Ok(None);
            }
            put_envelope(&db, &json)?;
            return row_by(&db, "env_id = ?", params![MAX_TEXT, env.id]);
        };
        let parents = serde_json::to_string(&h.parents)?;
        let islandmail_core::Attest { sig, key, .. } = &h.attest;
        let replay = db.prepare("SELECT 1 FROM messages WHERE agent_sig = ?")?.exists([sig])?;
        let n = db.execute(
            "INSERT OR IGNORE INTO messages (env_id, day, ts, sender, sender_sub, recipient, thread, mode, text, \
             readers, parents, node, received, blobs, files, agent_sig, kind, meta, mentions, reply_to, audience, agent_key, ck) \
             VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            params![
                env.id,
                env.day(),
                env.ts,
                h.from,
                v.sender_sub,
                h.to,
                h.thread,
                if replay { "dup" } else { h.mode.as_str() },
                if replay { None } else { text },
                if replay { None } else { readers },
                parents,
                env.node,
                received_ms,
                serde_json::to_string(&env.blobs)?,
                if replay { "[]" } else { files },
                (!replay).then_some(sig),
                if replay || extra.kind.is_empty() { "mail" } else { extra.kind },
                if replay { None } else { extra.meta.as_deref() },
                if replay { None } else { extra.mentions.as_deref() },
                if replay { None } else { extra.reply_to.as_deref() },
                if replay { "[]".to_string() } else { serde_json::to_string(&h.audience)? },
                key.trim_end_matches('='),
                (!replay).then(|| seal_ck(&self.ck_key, &env.id, ck)).transpose()?,
            ],
        )?;
        if n == 0 {
            return Ok(None);
        }
        put_envelope(&db, &json)?;
        if replay {
            return Ok(None);
        }
        row_by(&db, "env_id = ?", params![MAX_TEXT, env.id])
    }

    pub fn last_id(&self) -> Result<i64> {
        let db = self.db.lock().unwrap();
        Ok(db.query_row("SELECT COALESCE(MAX(id), 0) FROM messages", [], |r| r.get(0))?)
    }

    #[cfg(test)]
    pub fn raw_ck(&self, env_id: &str) -> Result<Option<String>> {
        Ok(self.db.lock().unwrap().query_row("SELECT ck FROM messages WHERE env_id = ?", [env_id], |r| r.get(0))?)
    }

    #[cfg(test)]
    pub fn set_raw_ck(&self, env_id: &str, ck: Option<&str>) -> Result<()> {
        self.db.lock().unwrap().execute("UPDATE messages SET ck = ? WHERE env_id = ?", params![ck, env_id])?;
        Ok(())
    }

    /// (recipient, text) of every local notice in `thread`, oldest first.
    #[cfg(test)]
    pub fn notices(&self, thread: &str) -> Result<Vec<(String, String)>> {
        let db = self.db.lock().unwrap();
        let mut st = db.prepare("SELECT recipient, text FROM messages WHERE day = 'local' AND thread = ? ORDER BY id")?;
        let rows = st.query_map([thread], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<rusqlite::Result<_>>()?;
        Ok(rows)
    }

    #[cfg(test)]
    pub fn set_received(&self, env_id: &str, ms: i64) -> Result<()> {
        self.db.lock().unwrap().execute("UPDATE messages SET received = ? WHERE env_id = ?", params![ms, env_id])?;
        Ok(())
    }

    #[cfg(test)]
    pub fn get(&self, id: i64, viewer: &Caller) -> Result<Option<Row>> {
        Ok(row_by(&self.db.lock().unwrap(), "id = ?", params![MAX_TEXT, id])?.filter(|r| self.visible(r, viewer)))
    }

    /// Return rows in local-id order, at most `limit` (1000) or PAGE_CHARS of text.
    pub fn query(&self, q: &Query, viewer: &Caller, text_cap: i64) -> Result<(Vec<Row>, bool)> {
        let mut wh = vec![visible_sql(viewer).to_string()];
        let mut args: Vec<Value> = vec![Value::Integer(text_cap), Value::Text(format!(",{},", norm(&viewer.name))),
                                        Value::Text(viewer.key.clone()), Value::Text(viewer.key.clone())];
        if q.to_me {
            // Addressed to the viewer, or mentioning it (a room post addresses no one).
            wh.push("sender_sub != ? AND (addressed_to(recipient, ?) OR instr(mentions, ?) > 0)".into());
            args.push(Value::Text(viewer.sub.clone()));
            args.push(Value::Text(viewer.name.clone()));
            args.push(Value::Text(format!(",{},", norm(&viewer.name))));
        }
        if let Some(a) = q.after {
            wh.push("id > ?".into());
            args.push(Value::Integer(a));
        }
        if let Some(b) = q.before {
            wh.push("id < ?".into());
            args.push(Value::Integer(b));
        }
        if let Some(t) = &q.thread {
            wh.push(format!("thread = ? AND {IN_ROOM}"));
            args.push(Value::Text(t.clone()));
        }
        if let Some(f) = &q.from {
            wh.push("sender LIKE ? ESCAPE '\\'".into());
            args.push(Value::Text(like_prefix(f)));
        }
        if let Some(t) = &q.to {
            wh.push("recipient LIKE ? ESCAPE '\\'".into());
            args.push(Value::Text(like_prefix(t)));
        }
        if let Some(s) = &q.q {
            wh.push("instr(lower(text), lower(?)) > 0".into());
            args.push(Value::Text(s.clone()));
        }
        let limit = q.latest.or(q.limit).unwrap_or(PAGE).min(PAGE);
        args.push(Value::Integer(limit + 1));
        let sql = format!(
            "SELECT {COLS} FROM messages WHERE {} ORDER BY id {} LIMIT ?",
            wh.join(" AND "),
            if q.latest.is_some() { "DESC" } else { "ASC" }
        );
        let db = self.db.lock().unwrap();
        let mut st = db.prepare(&sql)?;
        let rows = page(st.query_map(params_from_iter(args), read_row)?, limit.max(0) as usize, q.latest.is_some());
        rows
    }

    pub fn thread_rows(&self, viewer: &Caller, limit: i64) -> Result<Vec<serde_json::Value>> {
        let db = self.db.lock().unwrap();
        let mut st = db.prepare(&format!(
            "SELECT m.thread, t.n, m.id, m.ts, m.sender, m.recipient, substr(m.text, 1, 300) AS snippet, m.env_id
             FROM (SELECT thread, COUNT(*) AS n, MAX(id) AS last FROM messages WHERE {} GROUP BY thread) t
             JOIN messages m ON m.id = t.last ORDER BY m.id DESC LIMIT ?",
            visible_sql(viewer)
        ))?;
        let rows = st
            .query_map(params![format!(",{},", norm(&viewer.name)), viewer.key, viewer.key, limit], |r| {
                Ok(json!({
                    "thread": r.get::<_, String>(0)?, "n": r.get::<_, i64>(1)?, "seq": r.get::<_, i64>(2)?,
                    "id": islandmail_core::short_id(&r.get::<_, String>(7)?),
                    "ts": r.get::<_, String>(3)?, "sender": r.get::<_, String>(4)?,
                    "recipient": r.get::<_, String>(5)?, "snippet": r.get::<_, Option<String>>(6)?.unwrap_or_default(),
                }))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// Sort lightweight metadata first, then load a page of visible bodies in display order (`islandmail_core::order`);
    /// `after` and `before` are local seq numbers of messages in that order.
    pub fn thread_causal(&self, thread: &str, viewer: &Caller, q: &Query, text_cap: i64) -> Result<(Vec<Row>, bool)> {
        let db = self.db.lock().unwrap();
        let mut graph = db.prepare("SELECT id, env_id, ts, received, reply_to FROM messages WHERE thread=?")?;
        let mut nodes = Vec::new();
        let mut records = graph.query([thread])?;
        while let Some(r) = records.next()? {
            let ts: String = r.get(2)?;
            let at = islandmail_core::order::display_ms(islandmail_core::parse_ts(&ts).unwrap_or(0), r.get(3)?);
            nodes.push((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, at, r.get::<_, Option<String>>(4)?));
        }
        let items: Vec<_> = nodes.iter()
            .map(|(_, id, at, reply_to)| islandmail_core::order::Item { id, at: *at, reply_to: reply_to.as_deref() })
            .collect();
        let mut order = islandmail_core::order::room_order(&items);
        let position = |id| order.iter().position(|&i| nodes[i].0 == id);
        let start = q.after.filter(|&id| id != 0).map_or(0, |id| position(id).map_or(order.len(), |i| i + 1));
        let end = q.before.map_or(order.len(), |id| position(id).unwrap_or(0));
        let window = &mut order[start.min(end)..end];
        if q.latest.is_some() { window.reverse(); }
        let limit = q.latest.or(q.limit).unwrap_or(PAGE).clamp(0, PAGE) as usize;
        let name = format!(",{},", norm(&viewer.name));
        let mut read = db.prepare(&format!("SELECT {COLS} FROM messages WHERE id=? AND {IN_ROOM} AND {}", visible_sql(viewer)))?;
        page(window.iter().filter_map(|&i| {
            read.query_row(params![text_cap, nodes[i].0, name, viewer.key, viewer.key], read_row).optional().transpose()
        }), limit, q.latest.is_some())
    }

    /// Thread heads: envelopes of the thread no other envelope of it names as a parent (latest 16 by ts).
    pub fn heads(&self, thread: &str) -> Result<Vec<String>> {
        let db = self.db.lock().unwrap();
        let mut st = db.prepare("SELECT env_id FROM (
            SELECT env_id FROM replicated WHERE thread = ?1 AND env_id NOT IN (
                SELECT p.value FROM messages m, json_each(m.parents) p WHERE m.thread = ?1
            ) ORDER BY ts DESC, env_id DESC LIMIT ?2
        ) ORDER BY env_id")?;
        let ids = st.query_map(params![thread, islandmail_core::envelope::MAX_PARENTS as i64], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        Ok(ids)
    }

    /// Anti-entropy: BLAKE3 over the sorted envelope ids of each day (the day is the envelope's ts date).
    pub fn day_hashes(&self) -> Result<BTreeMap<String, String>> {
        self.day_hashes_for(None)
    }

    /// `day_hashes` as peers are told them: without this node's held mail (`Served`).
    pub fn served_day_hashes(&self, served: &Served) -> Result<BTreeMap<String, String>> {
        self.day_hashes_for(Some(served))
    }

    fn day_hashes_for(&self, served: Option<&Served>) -> Result<BTreeMap<String, String>> {
        let db = self.db.lock().unwrap();
        // Dropped envelopes (`pruned`) count as held: the hash matches peers that keep them, and no peer resends them.
        let mut st = db.prepare("SELECT day, env_id FROM replicated
                                 WHERE NOT (ts > ?2 AND node = ?1)
                                 UNION SELECT day, env_id FROM pruned ORDER BY day, env_id")?;
        // Unserved, ?2 sorts after every ts: no row is left out.
        let (me, now) = served.map_or((String::new(), "~".into()), |s| (s.me.clone(), islandmail_core::ts_from_millis(s.now_ms)));
        let mut out = BTreeMap::<String, islandmail_core::anchor::DayHasher>::new();
        let mut rows = st.query(params![me, now])?;
        while let Some(r) = rows.next()? {
            out.entry(r.get(0)?).or_default().add(&r.get::<_, String>(1)?);
        }
        Ok(out.into_iter().map(|(d, h)| (d, h.finish())).collect())
    }

    /// A day's ids in the set an anchor signs: every id held or dropped for it but the late ones, from `after` on.
    pub fn anchored_ids(&self, day: &str, after: &str, limit: usize) -> Result<Vec<String>> {
        let db = self.db.lock().unwrap();
        let mut st = db.prepare("SELECT env_id FROM (SELECT env_id FROM messages WHERE day = ?1 AND env_id > ?2
                                   UNION SELECT env_id FROM pruned WHERE day = ?1 AND env_id > ?2)
                                 WHERE env_id NOT IN (SELECT env_id FROM late) ORDER BY env_id LIMIT ?3")?;
        let ids = st.query_map(params![day, after, limit as i64], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?;
        Ok(ids)
    }

    /// The hash of `anchored_ids` for a day.
    pub fn anchored_hash(&self, day: &str) -> Result<String> {
        let mut h = islandmail_core::anchor::DayHasher::default();
        self.anchored_ids(day, "", usize::MAX >> 1)?.iter().for_each(|id| h.add(id));
        Ok(h.finish())
    }

    /// Marks ids late (`late`): held for `day`, but outside its fixed set.
    pub fn mark_late(&self, day: &str, ids: &[String]) -> Result<()> {
        let db = self.db.lock().unwrap();
        let mut st = db.prepare("INSERT OR IGNORE INTO late (env_id, day) VALUES (?, ?)")?;
        for id in ids {
            st.execute(params![id, day])?;
        }
        Ok(())
    }

    /// Stores a verified anchor. A node's first hybrid key is pinned; at most two hashes per node and day are kept
    /// (two show that it equivocated). Ok(true) when new.
    pub fn put_anchor(&self, a: &islandmail_core::anchor::Anchor) -> Result<bool> {
        let mut db = self.db.lock().unwrap();
        let tx = db.transaction()?;
        tx.execute("INSERT OR IGNORE INTO anchor_keys (node, spec) VALUES (?, ?)", params![a.node, a.spec])?;
        let pinned: String = tx.query_row("SELECT spec FROM anchor_keys WHERE node = ?", [&a.node], |r| r.get(0))?;
        anyhow::ensure!(pinned == a.spec, "anchor key differs from the one pinned for node {}", a.node);
        let held: i64 = tx.query_row("SELECT count(*) FROM anchors WHERE day = ? AND node = ? AND hash <> ?",
                                     params![a.day, a.node, a.hash], |r| r.get(0))?;
        let new = held < 2 && tx.execute("INSERT OR IGNORE INTO anchors (day, node, hash, ts, sig) VALUES (?, ?, ?, ?, ?)",
                                         params![a.day, a.node, a.hash, a.ts, a.sig])? == 1;
        tx.commit()?;
        Ok(new)
    }

    /// Whether `node` anchored `day` here (with `hash`, when given).
    pub fn has_anchor(&self, day: &str, node: &str, hash: Option<&str>) -> Result<bool> {
        let db = self.db.lock().unwrap();
        Ok(db.query_row("SELECT EXISTS (SELECT 1 FROM anchors WHERE day = ?1 AND node = ?2 AND (?3 IS NULL OR hash = ?3))",
                        params![day, node, hash], |r| r.get(0))?)
    }

    /// Every stored anchor for these days.
    pub fn anchors(&self, days: &[String]) -> Result<Vec<islandmail_core::anchor::Anchor>> {
        let db = self.db.lock().unwrap();
        let mut st = db.prepare("SELECT a.node, a.hash, a.ts, a.sig, k.spec FROM anchors a JOIN anchor_keys k USING (node)
                                 WHERE a.day = ? ORDER BY a.node, a.hash")?;
        let mut out = Vec::new();
        for day in days {
            let rows = st.query_map([day], |r| Ok(islandmail_core::anchor::Anchor {
                v: 1, node: r.get(0)?, day: day.clone(), hash: r.get(1)?, ts: r.get(2)?, sig: r.get(3)?, spec: r.get(4)?,
            }))?;
            out.extend(rows.collect::<rusqlite::Result<Vec<_>>>()?);
        }
        Ok(out)
    }

    /// A day's envelope ids, as peers are told them (`Served`).
    pub fn ids_for_day(&self, day: &str, after: &str, limit: usize, served: &Served) -> Result<Vec<String>> {
        let db = self.db.lock().unwrap();
        let mut st = db.prepare(&format!("SELECT env_id FROM replicated WHERE day = ?5 AND env_id > ?6 AND {} ORDER BY env_id LIMIT ?7",
                                         Served::SQL))?;
        let ids = st.query_map(served.params([day.to_string().into(), after.to_string().into(), (limit as i64).into()]), |r| r.get(0))?.collect::<rusqlite::Result<Vec<String>>>()?;
        Ok(ids)
    }

    /// `envelopes` as peers get them (`Served`).
    pub fn served_envelopes(&self, ids: &[String], served: &Served) -> Result<Vec<String>> {
        let db = self.db.lock().unwrap();
        let mut st = db.prepare(&format!("SELECT env FROM replicated WHERE env_id = ?5 AND {}", Served::SQL))?;
        let mut out = Vec::new();
        for id in ids {
            if let Some(e) = st.query_row(served.params([id.clone().into()]), |r| r.get::<_, String>(0)).optional()? {
                out.push(e);
            }
        }
        Ok(out)
    }

    /// An attachment as peers get it: only while an envelope naming it is served (`Served`).
    pub fn served_blob(&self, id: &str, served: &Served) -> Result<Option<Vec<u8>>> {
        let db = self.db.lock().unwrap();
        Ok(db.query_row(&format!("SELECT data FROM blobs WHERE id = ?5 AND EXISTS (SELECT 1 FROM replicated m, json_each(m.blobs) j
                                  WHERE j.value = ?5 AND {})", Served::SQL), served.params([id.to_string().into()]), |r| r.get(0)).optional()?)
    }

    pub fn envelopes(&self, ids: &[String]) -> Result<Vec<String>> {
        let db = self.db.lock().unwrap();
        let mut st = db.prepare("SELECT env FROM replicated WHERE env_id = ?")?;
        let mut out = Vec::new();
        for id in ids {
            if let Some(e) = st.query_row([id], |r| r.get::<_, String>(0)).optional()? {
                out.push(e);
            }
        }
        Ok(out)
    }

    /// The same sender's identical message within the repeat window (a client resending after a dropped answer).
    pub fn repeat(&self, who: &Caller, since_ts: &str, to: &str, thread: &str, text: &str) -> Result<Option<Row>> {
        row_by(&self.db.lock().unwrap(), "sender_sub = ? AND sender = ? AND agent_key = ? AND ts > ? AND recipient = ? \
               AND thread = ? AND text = ? AND files = '[]' ORDER BY id DESC LIMIT 1",
               params![MAX_TEXT, who.sub, who.name, who.key, since_ts, to, thread, text])
    }

    /// Records an agent token's jti as used. Ok(false): it was used before (a replay). Rows are kept until the token
    /// expires (plus the clock skew), so the check survives a restart; expired rows are dropped as new ones come in.
    pub fn use_token(&self, name: &str, jti: &str, exp_ms: i64, now_ms: i64) -> Result<bool> {
        let db = self.db.lock().unwrap();
        let fresh = db.execute(
            "INSERT OR IGNORE INTO used_tokens (name, jti, exp) VALUES (?, ?, ?)",
            params![norm(name), jti, exp_ms + islandmail_core::agent_token::SKEW_S * 1000],
        )? == 1;
        if fresh && db.last_insert_rowid() % 256 == 0 {
            db.execute("DELETE FROM used_tokens WHERE exp < ?", params![now_ms])?;
        }
        Ok(fresh)
    }

    pub fn seen(&self, name: &str, sub: &str, at_ms: i64) -> Result<()> {
        let db = self.db.lock().unwrap();
        db.execute(
            "INSERT INTO names (name, sub, seen) VALUES (?, ?, ?) ON CONFLICT(name) DO UPDATE SET \
             sub = excluded.sub, seen = MAX(seen, excluded.seen)",
            params![name.chars().take(120).collect::<String>(), sub, at_ms],
        )?;
        Ok(())
    }

    /// The first authenticated public key seen for a peer in an interval survives restarts.
    pub fn remember_encryption_key(&self, key: &islandmail_core::node_key::NodeEncryptionKey) -> Result<()> {
        let db = self.db.lock().unwrap();
        let record = serde_json::to_string(key)?;
        let changed = db.execute("INSERT INTO node_encryption_keys VALUES (?1,?2,?3)
            ON CONFLICT(node) DO UPDATE SET epoch=excluded.epoch, record=excluded.record
            WHERE excluded.epoch > node_encryption_keys.epoch",
            params![key.node, key.epoch, record])?;
        if changed == 0 {
            let matches = db.prepare("SELECT 1 FROM node_encryption_keys WHERE node=? AND epoch=? AND record->>'x25519'=?")?
                .exists(params![key.node, key.epoch, key.x25519])?;
            anyhow::ensure!(matches, "peer encryption key rolled back or changed within an interval");
        }
        Ok(())
    }

    /// `remember_encryption_key` for the hybrid record: the first one seen for a peer in an interval survives restarts.
    pub fn remember_hybrid_key(&self, key: &islandmail_core::node_key::NodeHybridKey) -> Result<()> {
        let db = self.db.lock().unwrap();
        let record = serde_json::to_string(key)?;
        let changed = db.execute("INSERT INTO node_hybrid_keys VALUES (?1,?2,?3)
            ON CONFLICT(node) DO UPDATE SET epoch=excluded.epoch, record=excluded.record
            WHERE excluded.epoch > node_hybrid_keys.epoch",
            params![key.node, key.epoch, record])?;
        if changed == 0 {
            let matches = db.prepare("SELECT 1 FROM node_hybrid_keys WHERE node=? AND epoch=? AND record->>'x25519'=?
                AND record->>'mlkem'=?")?.exists(params![key.node, key.epoch, key.x25519, key.mlkem])?;
            anyhow::ensure!(matches, "peer hybrid encryption key rolled back or changed within an interval");
        }
        Ok(())
    }

    pub fn peer_hybrid_keys(&self, nodes: &[String], epoch: i64) -> Result<Vec<islandmail_core::node_key::NodeHybridKey>> {
        let db = self.db.lock().unwrap();
        let mut st = db.prepare("SELECT record FROM node_hybrid_keys
            WHERE node IN (SELECT value FROM json_each(?)) AND epoch=? ORDER BY node")?;
        let rows = st.query_map(params![serde_json::to_string(nodes)?, epoch], |r| r.get::<_, String>(0))?;
        rows.map(|row| Ok(serde_json::from_str(&row?)?)).collect()
    }

    /// Keeps an identity's self-signed ML-KEM key (checked by the caller). The first one for a key stays: an identity
    /// derives exactly one, so another record for the same key is refused; a network-bound record (`bound`) of the
    /// same key replaces a v1 one. Ok(true) when new.
    pub fn put_identity_kem(&self, r: &islandmail_core::kem::IdentityKem, bound: bool) -> Result<bool> {
        let db = self.db.lock().unwrap();
        let held: i64 = db.query_row("SELECT count(*) FROM identity_kems", [], |row| row.get(0))?;
        let known: Option<String> = db.query_row("SELECT record->>'mlkem' FROM identity_kems WHERE key = ?", [&r.key],
                                                 |row| row.get(0)).optional()?;
        match known {
            Some(k) => {
                anyhow::ensure!(k == r.mlkem, "another ML-KEM key is already known for {}", r.key);
                if bound {
                    db.execute("UPDATE identity_kems SET record = ? WHERE key = ?", params![serde_json::to_string(r)?, r.key])?;
                }
                Ok(false)
            }
            None => {
                anyhow::ensure!(held < MAX_IDENTITY_KEMS, "this node already holds {MAX_IDENTITY_KEMS} ML-KEM key records");
                Ok(db.execute("INSERT OR IGNORE INTO identity_kems (key, record) VALUES (?, ?)",
                              params![r.key, serde_json::to_string(r)?])? > 0)
            }
        }
    }

    /// The stored identity ML-KEM records of `keys` (to pass on in sync).
    pub fn identity_kem_records(&self, keys: &[String]) -> Result<Vec<islandmail_core::kem::IdentityKem>> {
        let db = self.db.lock().unwrap();
        let mut st = db.prepare("SELECT record FROM identity_kems WHERE key IN (SELECT value FROM json_each(?)) ORDER BY key")?;
        let rows = st.query_map([serde_json::to_string(keys)?], |r| r.get::<_, String>(0))?;
        rows.map(|row| Ok(serde_json::from_str(&row?)?)).collect()
    }

    /// The ML-KEM key an identity published, if this node has its record.
    pub fn identity_kem(&self, key: &islandmail_core::keys::PublicKey, list: &islandmail_core::MemberList,
                        hybrid: Option<&islandmail_core::sigs::KeySpec>) -> Result<Option<islandmail_core::kem::KemPublic>> {
        let db = self.db.lock().unwrap();
        let record: Option<String> = db.query_row("SELECT record FROM identity_kems WHERE key = ?",
            [islandmail_core::keys::fmt_key(key)], |row| row.get(0)).optional()?;
        drop(db);
        let Some(record) = record else { return Ok(None) };
        // A v1 record once the trust file takes only bound ones counts as no record (its identity re-issues it bound).
        let Ok((signer, ek, _)) = serde_json::from_str::<islandmail_core::kem::IdentityKem>(&record)?.verify(list, hybrid) else { return Ok(None) };
        anyhow::ensure!(signer == *key, "stored ML-KEM key record is for another key");
        Ok(Some(ek))
    }

    pub fn peer_encryption_keys(&self, nodes: &[String], epoch: i64) -> Result<Vec<islandmail_core::node_key::NodeEncryptionKey>> {
        let db = self.db.lock().unwrap();
        let mut st = db.prepare("SELECT record FROM node_encryption_keys
            WHERE node IN (SELECT value FROM json_each(?)) AND epoch=? ORDER BY node")?;
        let rows = st.query_map(params![serde_json::to_string(nodes)?, epoch], |r| r.get::<_, String>(0))?;
        rows.map(|row| Ok(serde_json::from_str(&row?)?)).collect()
    }

    /* Certificates, keyed by (issuing node, agent key): one node's certificate never displaces another's. */

    /// Ok(true) when new. A second certificate from the same node for the same key is ignored, and so is anything
    /// past MAX_CERTS_PER_NODE from one node, so no node can crowd out the others'; except that a network-bound one
    /// replaces the same node's v1 certificate for that key and name.
    pub fn put_cert(&self, c: &islandmail_core::Cert) -> Result<bool> {
        let db = self.db.lock().unwrap();
        if c.bound() && db.execute("UPDATE certs SET json = ? WHERE node = ? AND key = ? AND lname = ? AND json->>'v' = 1",
                                   params![serde_json::to_string(c)?, c.node, c.key, norm(&c.name)])? > 0 {
            return Ok(true);
        }
        let held: i64 = db.query_row("SELECT count(*) FROM certs WHERE node = ?", [&c.node], |r| r.get(0))?;
        anyhow::ensure!(held < MAX_CERTS_PER_NODE, "this node already holds {MAX_CERTS_PER_NODE} certificates from {}", c.node);
        Ok(db.execute("INSERT OR IGNORE INTO certs (node, key, lname, json) VALUES (?, ?, ?, ?)",
                      params![c.node, c.key, norm(&c.name), serde_json::to_string(c)?])? > 0)
    }

    fn trust_rows<T: serde::de::DeserializeOwned>(&self, table: &str, clause: &str, args: &[&dyn rusqlite::ToSql], limit: i64) -> Result<Vec<T>> {
        let db = self.db.lock().unwrap();
        let mut st = db.prepare(&format!("SELECT json FROM {table} {clause} ORDER BY node, key LIMIT {limit}"))?;
        let rows = st.query_map(args, |r| r.get::<_, String>(0))?;
        rows.map(|row| Ok(serde_json::from_str(&row?)?)).collect()
    }

    /// Stored certificates whose issuer had not revoked that key at the requested instant.
    pub fn certs_at(&self, name: Option<&str>, at_ms: i64) -> Result<Vec<islandmail_core::Cert>> {
        let eligible = "WHERE NOT EXISTS (SELECT 1 FROM revocations r
                        WHERE r.node=certs.node AND r.key=certs.key AND r.ts <= ?1)";
        match name {
            Some(name) => self.trust_rows("certs", &format!("{eligible} AND lname = ?2"), &[&at_ms, &norm(name)], -1),
            None => self.trust_rows("certs", eligible, &[&at_ms], -1),
        }
    }

    /// `node`'s v1 (unbound) rows of `table` (certs or revocations).
    pub fn v1_trust<T: serde::de::DeserializeOwned>(&self, table: &str, node: &str) -> Result<Vec<T>> {
        self.trust_rows(table, "WHERE node = ? AND json->>'v' = 1", &[&node], -1)
    }

    pub fn cert(&self, node: &str, key: &str) -> Result<Option<islandmail_core::Cert>> {
        Ok(self.trust_rows("certs", "WHERE node = ? AND key = ?", &[&node, &key], 1)?.pop())
    }

    pub fn sync_trust(&self, issuer: Option<&str>, limit: usize) -> Result<(Vec<islandmail_core::Cert>, Vec<islandmail_core::Revocation>, bool)> {
        let issuer_param: &[&dyn rusqlite::ToSql] = &[&issuer];
        let (clause, args) = if issuer.is_some() { ("WHERE node = ?", issuer_param) } else { ("", &[][..]) };
        let mut certs = self.trust_rows("certs", clause, args, limit as i64 + 1)?;
        let mut revocations = self.trust_rows("revocations", clause, args, limit as i64 + 1)?;
        let more = certs.len() > limit || revocations.len() > limit;
        certs.truncate(limit);
        revocations.truncate(limit);
        Ok((certs, revocations, more))
    }

    /// Ok(true) when new or earlier than the one held (the earliest revocation of a (node, key) counts).
    pub fn put_revocation(&self, r: &islandmail_core::Revocation) -> Result<bool> {
        let db = self.db.lock().unwrap();
        Self::insert_revocation(&db, r)
    }

    fn insert_revocation(db: &Connection, r: &islandmail_core::Revocation) -> Result<bool> {
        let held: i64 = db.query_row("SELECT count(*) FROM revocations WHERE node = ? AND key <> ?", [&r.node, &r.key], |x| x.get(0))?;
        anyhow::ensure!(held < MAX_CERTS_PER_NODE, "this node already holds {MAX_CERTS_PER_NODE} revocations from {}", r.node);
        Ok(db.execute("INSERT INTO revocations (node, key, ts, json) VALUES (?, ?, ?, ?)
                       ON CONFLICT (node, key) DO UPDATE SET ts = excluded.ts, json = excluded.json
                       WHERE excluded.ts < revocations.ts
                          OR (excluded.ts = revocations.ts AND revocations.json->>'v' = 1 AND excluded.json->>'v' = 2)",
                      params![r.node, r.key, r.ts_ms(), serde_json::to_string(r)?])? > 0)
    }

    /// Consume the owner's signed timestamp and revoke this generation in one durable transaction.
    /// Returning None means the same or a newer request has already been applied to this name.
    pub fn revoke_local(&self, seed: &islandmail_core::keys::Seed, network: Option<&str>, name: &str, signed_ms: i64)
                        -> Result<Option<Vec<islandmail_core::Revocation>>> {
        let mut db = self.db.lock().unwrap();
        let tx = db.transaction()?;
        let name = norm(name);
        if tx.execute("INSERT INTO revoke_requests(lname,last_ms) VALUES (?,?)
                       ON CONFLICT(lname) DO UPDATE SET last_ms=excluded.last_ms
                       WHERE revoke_requests.last_ms < excluded.last_ms", params![name, signed_ms])? == 0 {
            return Ok(None);
        }
        let node = islandmail_core::keys::fmt_key(&seed.public());
        let certs = {
            let mut st = tx.prepare("SELECT c.json FROM certs c LEFT JOIN revocations r USING(node,key)
                                     WHERE c.node=? AND c.lname=? AND r.key IS NULL")?;
            let rows = st.query_map(params![node, name], |r| r.get::<_, String>(0))?;
            rows.collect::<rusqlite::Result<Vec<_>>>()?
        };
        let mut out = Vec::new();
        let now = islandmail_core::now_ts();
        for raw in certs {
            let c: islandmail_core::Cert = serde_json::from_str(&raw)?;
            if islandmail_core::parse_ts(&c.issued).context("invalid stored issuance time")? > signed_ms { continue; }
            let r = islandmail_core::Revocation::sign(seed, network, &c.name, &c.agent_key()?, &now);
            Self::insert_revocation(&tx, &r)?;
            out.push(r);
        }
        tx.commit()?;
        Ok(Some(out))
    }

    pub fn revoked_at(&self, node: &str, key: &str) -> Result<Option<i64>> {
        let db = self.db.lock().unwrap();
        Ok(db.query_row("SELECT ts FROM revocations WHERE node = ? AND key = ?", params![node, key], |r| r.get(0)).optional()?)
    }

    pub fn names(&self, members: &[islandmail_core::Member]) -> Result<Vec<(String, String, i64)>> {
        let db = self.db.lock().unwrap();
        let mut st = db.prepare(
            "SELECT m.value->>'name', m.value->>'sub', COALESCE(n.seen, 0)
             FROM json_each(?) m LEFT JOIN names n ON n.name = m.value->>'name' AND n.sub = m.value->>'sub'
             ORDER BY COALESCE(n.seen, 0) DESC, m.value->>'name'")?;
        let rows = st.query_map([serde_json::to_string(members)?], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
            .collect::<rusqlite::Result<_>>()?;
        Ok(rows)
    }

    pub fn cursor(&self, sub: &str) -> Result<i64> {
        let db = self.db.lock().unwrap();
        db.execute("INSERT OR IGNORE INTO cursors (sub, last_id) SELECT ?, COALESCE(MAX(id), 0) FROM messages", [sub])?;
        Ok(db.query_row("SELECT last_id FROM cursors WHERE sub = ?", [sub], |r| r.get(0))?)
    }

    pub fn advance_cursor(&self, sub: &str, id: i64) -> Result<()> {
        let db = self.db.lock().unwrap();
        db.execute(
            "INSERT INTO cursors (sub, last_id) VALUES (?, ?) ON CONFLICT(sub) DO UPDATE SET \
             last_id = MAX(last_id, excluded.last_id)",
            params![sub, id],
        )?;
        Ok(())
    }

    /* Attachments */

    pub fn put_blob(&self, id: &str, data: &[u8], now_ms: i64) -> Result<()> {
        let db = self.db.lock().unwrap();
        db.execute(
            "INSERT OR IGNORE INTO blobs (id, data, size, created) VALUES (?, ?, ?, ?)",
            params![id, data, data.len() as i64, now_ms],
        )?;
        Ok(())
    }

    pub fn get_blob(&self, id: &str) -> Result<Option<Vec<u8>>> {
        let db = self.db.lock().unwrap();
        Ok(db.query_row("SELECT data FROM blobs WHERE id = ?", [id], |r| r.get(0)).optional()?)
    }



    /// The node that wrote an envelope naming attachment `id`.
    pub fn blob_writer(&self, id: &str) -> Result<Option<islandmail_core::keys::PublicKey>> {
        let db = self.db.lock().unwrap();
        let node: Option<String> = db.query_row("SELECT m.node FROM messages m, json_each(m.blobs) b \
                                                 WHERE b.value = ? LIMIT 1", [id], |r| r.get(0)).optional()?;
        node.map(|n| islandmail_core::keys::parse_key(&n)).transpose()
    }

    /// Blob ids some stored envelope references that this node does not hold yet.
    pub fn missing_blobs(&self, after: &str, limit: usize) -> Result<Vec<String>> {
        let db = self.db.lock().unwrap();
        let mut st = db.prepare("SELECT id FROM pending_blobs WHERE id > ? ORDER BY id LIMIT ?")?;
        let rows = st.query_map(params![after, i64::try_from(limit)?], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?;
        Ok(rows)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn save_upload(&self, id: &str, blob: &[u8], owner: &str, name: &str, ty: &str, size: i64,
                       key: &str, now: i64, quota: i64) -> Result<bool> {
        let mut db = self.db.lock().unwrap();
        let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let used: i64 = tx.query_row("SELECT COALESCE(SUM(size), 0) FROM uploads WHERE owner=?", [owner], |r| r.get(0))?;
        if size > quota - used { return Ok(false); }
        tx.execute("INSERT INTO blobs (id, data, size, created) VALUES (?, ?, ?, ?)", params![id, blob, blob.len() as i64, now])?;
        tx.execute("INSERT INTO uploads (id, owner, name, type, size, key, created) VALUES (?, ?, ?, ?, ?, ?, ?)",
                   params![id, owner, name, ty, size, key, now])?;
        tx.commit()?;
        Ok(true)
    }

    /// File references {id, name, type, size, key} the viewer may use: its own upload first, then the attachments with
    /// this id of messages it can read, oldest first. Several messages can name one blob, and a member node can write
    /// one naming someone else's blob with a wrong key, so callers use the first whose key opens the blob.
    pub fn find_files(&self, id: &str, viewer: &Caller) -> Result<Vec<serde_json::Value>> {
        let db = self.db.lock().unwrap();
        let mut out = Vec::new();
        let up = db
            .query_row(
                "SELECT name, type, size, key FROM uploads WHERE id = ? AND reads_as(owner, ?)",
                [id, &viewer.key],
                |r| {
                    Ok(json!({ "id": id, "name": r.get::<_, String>(0)?, "type": r.get::<_, String>(1)?,
                               "size": r.get::<_, i64>(2)?, "key": r.get::<_, String>(3)? }))
                },
            )
            .optional()?;
        out.extend(up);
        let mut st = db.prepare(&format!(
            "SELECT DISTINCT f.value FROM messages, json_each(messages.files) f WHERE f.value->>'id' = ? AND {}
             ORDER BY messages.id, f.key", visible_sql(viewer)
        ))?;
        for row in st.query_map(params![id, format!(",{},", norm(&viewer.name)), viewer.key, viewer.key], |r| r.get::<_, String>(0))? {
            out.push(serde_json::from_str(&row?)?);
        }
        Ok(out)
    }

    /* Rooms */

    /// Readable membership events of one room (this node's view): (env id, ts, sender, meta JSON).
    /// Rooms with a membership event that may be a vouch (`Node::room_vouched` reads them properly).
    pub fn vouch_rooms(&self) -> Result<Vec<String>> {
        let db = self.db.lock().unwrap();
        let mut st = db.prepare("SELECT DISTINCT thread FROM messages WHERE kind = 'event' AND meta LIKE '%vouch%'")?;
        let rows = st.query_map([], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?;
        Ok(rows)
    }

    /// The threads with a room event (the rooms that have a state).
    pub fn event_threads(&self) -> Result<Vec<String>> {
        let db = self.db.lock().unwrap();
        let mut st = db.prepare("SELECT DISTINCT thread FROM messages WHERE kind = 'event'")?;
        let rows = st.query_map([], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?;
        Ok(rows)
    }

    /// Whether `viewer` sees a row of `thread` in its room (a room `room_rows` lists for it).
    pub fn sees_room(&self, thread: &str, viewer: &Caller) -> Result<bool> {
        let db = self.db.lock().unwrap();
        let sql = format!("SELECT 1 FROM messages WHERE thread = ? AND {IN_ROOM} AND {}", visible_sql(viewer));
        let seen = db.prepare(&sql)?.exists(params![thread, format!(",{},", norm(&viewer.name)), viewer.key, viewer.key])?;
        Ok(seen)
    }

    pub fn room_events(&self, thread: &str) -> Result<Vec<(String, String, String, String)>> {
        let db = self.db.lock().unwrap();
        let mut st = db.prepare("SELECT env_id, ts, sender, meta FROM messages WHERE kind = 'event' AND thread = ? \
                                 AND text IS NOT NULL AND meta IS NOT NULL")?;
        let rows = st.query_map([thread], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
            .collect::<rusqlite::Result<_>>()?;
        Ok(rows)
    }

    /// The rooms (threads) with a message the viewer can see, latest first: thread, count, last row fields (the last
    /// message, else the last membership event), the viewer's unread count (after its read cursor, not its own), and
    /// the distinct senders.
    pub fn room_rows(&self, viewer: &Caller, limit: i64) -> Result<Vec<serde_json::Value>> {
        let db = self.db.lock().unwrap();
        let name = format!(",{},", norm(&viewer.name));
        let mut st = db.prepare(&format!(
            "WITH r AS (SELECT thread, MAX(last_id) AS last_id FROM room_reads WHERE reads_as(viewer, ?) GROUP BY thread),
                  t AS (SELECT thread, COUNT(*) AS n, COALESCE(MAX(CASE WHEN kind != 'event' THEN id END), MAX(id)) AS last,
                               json_group_array(DISTINCT sender) AS senders,
                               COUNT(CASE WHEN id > COALESCE(r.last_id, 0) AND sender_sub != ? THEN 1 END) AS unread,
                               COUNT(CASE WHEN id > COALESCE(r.last_id, 0) AND sender_sub != ? AND instr(mentions, ?) > 0 THEN 1 END)
                                 AS unread_mentions
                        FROM messages LEFT JOIN r USING (thread) WHERE {IN_ROOM} AND {} GROUP BY thread)
             SELECT m.thread, t.n, m.id, m.ts, m.sender, substr(m.text, 1, 300), t.senders, t.unread, t.unread_mentions,
                    m.kind, m.env_id, m.recipient, m.mentions
             FROM t JOIN messages m ON m.id = t.last ORDER BY m.id DESC LIMIT ?", visible_sql(viewer)))?;
        let k = &viewer.key;
        let rows = st
            .query_map(params![k, viewer.sub, viewer.sub, name, name, k, k, limit], |r| {
                Ok(json!({
                    "room": r.get::<_, String>(0)?, "n": r.get::<_, i64>(1)?, "seq": r.get::<_, i64>(2)?,
                    "id": islandmail_core::short_id(&r.get::<_, String>(10)?),
                    "ts": r.get::<_, String>(3)?, "sender": r.get::<_, String>(4)?,
                    "snippet": r.get::<_, Option<String>>(5)?.unwrap_or_default(),
                    "senders": serde_json::from_str::<serde_json::Value>(&r.get::<_, String>(6)?).unwrap_or(json!([])),
                    "unread": r.get::<_, i64>(7)?, "unread_mentions": r.get::<_, i64>(8)?,
                    "last_kind": r.get::<_, String>(9)?, "to": r.get::<_, String>(11)?,
                    "mentions": r.get::<_, Option<String>>(12)?.unwrap_or_default(),
                }))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// Distinct senders of a thread's rows the viewer can see (an open room's participants): a sender of mail the
    /// viewer cannot read is not named to it.
    pub fn room_senders(&self, thread: &str, viewer: &Caller) -> Result<Vec<String>> {
        let db = self.db.lock().unwrap();
        let mut st = db.prepare(&format!("SELECT DISTINCT sender FROM messages WHERE thread = ? AND {IN_ROOM} AND {} ORDER BY sender",
                                         visible_sql(viewer)))?;
        let rows = st.query_map(params![thread, format!(",{},", norm(&viewer.name)), viewer.key, viewer.key], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        Ok(rows)
    }

    /// Whether `name` wrote a room post or membership event in `thread` (it took part in the room, not only was added).
    pub fn wrote_in(&self, thread: &str, name: &str) -> Result<bool> {
        let db = self.db.lock().unwrap();
        let mut st = db.prepare("SELECT DISTINCT sender FROM messages WHERE thread = ? AND kind IN ('post', 'event') AND text IS NOT NULL")?;
        let senders = st.query_map([thread], |r| r.get::<_, String>(0))?.collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(senders.iter().any(|s| islandmail_core::addr::same(s, name)))
    }

    pub fn mark_read(&self, viewer: &Caller, thread: &str, id: i64) -> Result<()> {
        let db = self.db.lock().unwrap();
        db.execute("INSERT INTO room_reads (viewer, thread, last_id) VALUES (?, ?, ?) ON CONFLICT(viewer, thread) \
                    DO UPDATE SET last_id = MAX(last_id, excluded.last_id)", params![viewer.key, thread, id])?;
        Ok(())
    }

    /// Visible rows whose shared id starts with `prefix` (or whose envelope hash is `prefix`), at most `limit`.
    pub fn by_prefix(&self, prefix: &str, viewer: &Caller, limit: usize) -> Result<Vec<Row>> {
        let prefix = prefix.trim().to_ascii_lowercase();
        let (lo, hi) = if islandmail_core::envelope::is_id(&prefix) {
            (prefix.clone(), prefix)
        } else {
            match islandmail_core::id_prefix_range(&prefix) {
                Some(r) => r,
                None => return Ok(Vec::new()),
            }
        };
        let db = self.db.lock().unwrap();
        let mut st = db.prepare(&format!(
            "SELECT {COLS} FROM messages WHERE env_id >= ? AND env_id <= ? AND {} ORDER BY env_id LIMIT ?", visible_sql(viewer)))?;
        let rows = st.query_map(params![MAX_TEXT, lo, hi, format!(",{},", norm(&viewer.name)), viewer.key, viewer.key, limit as i64],
                                read_row)?
            .collect::<rusqlite::Result<_>>()?;
        Ok(rows)
    }

    /// The visible row of an envelope (for quotes and replies).
    pub fn by_env(&self, env_id: &str, viewer: &Caller) -> Result<Option<Row>> {
        let row = row_by(&self.db.lock().unwrap(), "env_id = ?", params![MAX_TEXT, env_id])?;
        Ok(row.filter(|r| self.visible(r, viewer) && (!viewer.is_node_view() || self.ui_shown(r))))
    }

    /// Content keys of a room's private rows the viewer can see, oldest first, for re-wrapping (key grants): the key
    /// this node opened the row with, or one it holds from a grant.
    pub fn room_keys(&self, thread: &str, viewer: &Caller, events_only: bool) -> Result<Vec<(String, String)>> {
        let filter = format!("mode = 'private' AND {} {}", visible_sql(viewer), if events_only { "AND kind = 'event'" } else { "" });
        self.content_keys(&filter, params![thread, format!(",{},", norm(&viewer.name)), viewer.key, viewer.key])
    }

    /// Content keys of an open room's membership events, oldest first: what a host trusted after they were sent
    /// needs to know the room (its create event above all). Members-mode rows only, so nothing private is here; the
    /// key this node opened the row with, or one it holds from a grant (so a host that got them by grant passes them on).
    pub fn room_event_keys(&self, thread: &str) -> Result<Vec<(String, String)>> {
        self.content_keys("mode = 'members' AND kind = 'event' AND text IS NOT NULL", [thread])
    }

    fn content_keys(&self, filter: &str, args: impl rusqlite::Params) -> Result<Vec<(String, String)>> {
        let db = self.db.lock().unwrap();
        let mut st = db.prepare(&format!(
            "SELECT env_id, COALESCE(ck, (SELECT ck FROM grants g WHERE g.env_id = messages.env_id LIMIT 1)) AS k \
             FROM messages WHERE thread = ? AND {filter} AND k IS NOT NULL ORDER BY ts, env_id"))?;
        let rows: Vec<(String, String)> = st.query_map(args, |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<rusqlite::Result<_>>()?;
        // A row's own key is under the store key; a granted one is as the grant carried it.
        rows.into_iter().map(|(id, k)| {
            let k = if k.starts_with(CK_PREFIX) { islandmail_core::b64u(&*open_ck(&self.ck_key, &id, &k)?) } else { k };
            Ok((id, k))
        }).collect()
    }

    /// The content key this node opened `env_id` with (under the store key), if it keeps one.
    pub fn content_key(&self, env_id: &str) -> Result<Option<[u8; 32]>> {
        let db = self.db.lock().unwrap();
        let k: Option<String> = db.query_row("SELECT ck FROM messages WHERE env_id = ?", [env_id], |r| r.get(0)).optional()?.flatten();
        drop(db);
        k.map(|k| open_ck(&self.ck_key, env_id, &k).map(|k| *k)).transpose()
    }

    /// Keeps the content key of a stored envelope that has none yet (under the store key).
    pub fn set_content_key(&self, env_id: &str, ck: &[u8; 32]) -> Result<()> {
        let sealed = seal_ck(&self.ck_key, env_id, ck)?;
        self.db.lock().unwrap().execute("UPDATE messages SET ck = ? WHERE env_id = ? AND ck IS NULL", params![sealed, env_id])?;
        Ok(())
    }

    /// Stored envelopes dated in [from, to) whose content key this node does not keep: (id, envelope JSON, whether
    /// its text is here). Before an epoch key is deleted, the node tries it on these (`Node::rekey_before_retire`).
    pub fn without_content_key(&self, from: &str, to: &str) -> Result<Vec<(String, String, bool)>> {
        let db = self.db.lock().unwrap();
        let mut st = db.prepare("SELECT env_id, env, text IS NOT NULL FROM replicated
            WHERE ck IS NULL AND mode != 'dup' AND ts >= ? AND ts < ? ORDER BY ts")?;
        let rows = st.query_map(params![from, to], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Record a key grant: `keys` may now read `env_id` with content key `ck`. Ok(true) when new.
    pub fn put_grant(&self, env_id: &str, keys: &[String], ck: &str, grant_env: &str, thread: &str) -> Result<bool> {
        let db = self.db.lock().unwrap();
        // A grant for an envelope dropped after relay_days: forget the drop, so the next sync fetches it again.
        db.execute("DELETE FROM pruned WHERE env_id = ?", [env_id])?;
        let mut n = 0;
        for k in keys {
            n += db.execute("INSERT OR IGNORE INTO grants (env_id, key, ck, grant_env, thread) VALUES (?, ?, ?, ?, ?)",
                            params![env_id, k, ck, grant_env, thread])?;
        }
        Ok(n > 0)
    }

    /// Grants held for an envelope: (content key, room it was granted in, grantee keys).
    pub fn grants_for(&self, env_id: &str) -> Result<Vec<(String, String, Vec<String>)>> {
        let db = self.db.lock().unwrap();
        let mut st = db.prepare("SELECT ck, thread, group_concat(key) FROM grants WHERE env_id = ? GROUP BY ck, thread")?;
        let rows = st.query_map([env_id], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get::<_, String>(2)?.split(',').map(String::from).collect()))
        })?.collect::<rusqlite::Result<_>>()?;
        Ok(rows)
    }

    /// The grant envelopes that carried content key `ck` for `env_id`.
    pub fn grant_sources(&self, env_id: &str, ck: &str) -> Result<Vec<String>> {
        let db = self.db.lock().unwrap();
        let mut st = db.prepare("SELECT DISTINCT grant_env FROM grants WHERE env_id = ? AND ck = ?")?;
        let rows = st.query_map(params![env_id, ck], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?;
        Ok(rows)
    }

    /// Every node's hybrid encryption record for `epoch` (passed on in sync: each is signed by its node).
    pub fn hybrid_keys_at(&self, epoch: i64, limit: usize) -> Result<Vec<islandmail_core::node_key::NodeHybridKey>> {
        let db = self.db.lock().unwrap();
        let mut st = db.prepare("SELECT record FROM node_hybrid_keys WHERE epoch = ? ORDER BY node LIMIT ?")?;
        let rows = st.query_map(params![epoch, limit as i64], |r| r.get::<_, String>(0))?;
        rows.map(|row| Ok(serde_json::from_str(&row?)?)).collect()
    }

    /// Forget a grant whose key does not open its envelope (or names another room).
    pub fn drop_grant(&self, env_id: &str, ck: &str) -> Result<()> {
        let db = self.db.lock().unwrap();
        db.execute("DELETE FROM grants WHERE env_id = ? AND ck = ?", params![env_id, ck])?;
        Ok(())
    }

    /// The stored envelope JSON, text presence and readers of a row.
    pub fn env_state(&self, env_id: &str) -> Result<Option<(String, bool, Option<String>)>> {
        let db = self.db.lock().unwrap();
        Ok(db.query_row("SELECT (SELECT env FROM envelopes e WHERE e.id = messages.id), text IS NOT NULL, readers FROM messages WHERE env_id = ? AND mode != 'dup'",
                        [env_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).optional()?)
    }

    /// When a held envelope arrived here (ms), and whether it is late.
    pub fn arrival(&self, env_id: &str) -> Result<Option<(i64, bool)>> {
        let db = self.db.lock().unwrap();
        Ok(db.query_row("SELECT received, EXISTS (SELECT 1 FROM late l WHERE l.env_id = m.env_id) FROM messages m
                         WHERE env_id = ?", [env_id], |r| Ok((r.get(0)?, r.get(1)?))).optional()?)
    }

    /// A row this node could not open, opened through a grant: fill in its header and body. A row whose sender
    /// signature is already here under another envelope stays sealed (a replay).
    pub fn fill_opened(&self, env_id: &str, read: Read<'_>, readers: Option<&str>, text: &str, files: &str, extra: &Extra) -> Result<()> {
        let db = self.db.lock().unwrap();
        let Read { header: h, v, ck } = read;
        db.execute("UPDATE OR IGNORE messages SET sender = ?, sender_sub = ?, recipient = ?, thread = ?, mode = ?, \
                    parents = ?, audience = ?, agent_key = ?, agent_sig = ?, readers = ?, text = ?, files = ?, kind = ?, \
                    meta = ?, mentions = ?, reply_to = ?, ck = ? WHERE env_id = ? AND mode = 'sealed'",
                   params![h.from, v.sender_sub, h.to, h.thread, h.mode.as_str(), serde_json::to_string(&h.parents)?,
                           serde_json::to_string(&h.audience)?, h.attest.key.trim_end_matches('='), h.attest.sig, readers,
                           text, files, extra.kind, extra.meta, extra.mentions, extra.reply_to,
                           seal_ck(&self.ck_key, env_id, ck)?, env_id])?;
        Ok(())
    }

    pub fn add_readers(&self, env_id: &str, names: &[String]) -> Result<()> {
        let db = self.db.lock().unwrap();
        let cur: Option<String> = db.query_row("SELECT readers FROM messages WHERE env_id = ?", [env_id], |r| r.get(0))
            .optional()?.flatten();
        let mut all: Vec<String> = cur.unwrap_or_default().split(',').filter(|s| !s.is_empty()).map(String::from).collect();
        all.extend(names.iter().map(|n| norm(n)));
        all.sort();
        all.dedup();
        db.execute("UPDATE messages SET readers = ? WHERE env_id = ?", params![format!(",{},", all.join(",")), env_id])?;
        Ok(())
    }

    pub fn count(&self) -> Result<i64> {
        let db = self.db.lock().unwrap();
        Ok(db.query_row("SELECT COUNT(*) FROM messages", [], |r| r.get(0))?)
    }
}

/// Marks a content key kept under the store key (base64url never contains '.').
const CK_PREFIX: &str = "k2.";

/// The folder beside a store that holds its key: `mail.sqlite` → `mail.nobackup/`. It carries a CACHEDIR.TAG (skipped
/// by tar --exclude-caches, borg, restic and others) and, on macOS, a Time Machine exclusion, so a backup or copy of the
/// data folder does not carry the key that opens the store.
pub fn key_dir(store: &Path) -> std::path::PathBuf {
    store.with_extension("nobackup")
}

const CACHEDIR_TAG: &str = "Signature: 8a477f597d28d172789f06886806bc55\n\
    # This folder holds the islandmail store key. Backup tools skip it on purpose: a backup of the data folder\n\
    # without this key cannot be read. Keep a copy of store.key apart from backups if you need to restore them.\n";

/// The store key (a random 32-byte seed in `<store>.nobackup/store.key`) and the two keys taken from it: SQLCipher's
/// key for the whole database file, and the key over each kept content key.
struct StoreKeys {
    db: zeroize::Zeroizing<[u8; 32]>,
    ck: zeroize::Zeroizing<[u8; 32]>,
}

impl StoreKeys {
    fn load(store: &Path) -> Result<StoreKeys> {
        let dir = key_dir(store);
        if !dir.exists() {
            crate::private_fs::create_dir(&dir)?;
        }
        crate::private_fs::restrict_dir(&dir)?;
        let tag = dir.join("CACHEDIR.TAG");
        if !tag.exists() {
            std::fs::write(&tag, CACHEDIR_TAG)?;
            // Time Machine's own exclusion as well. tmutil takes ~10 s, so it runs beside the node, never in its way.
            #[cfg(all(target_os = "macos", not(test)))]
            {
                let dir = dir.clone();
                std::thread::spawn(move || {
                    if let Err(e) = std::process::Command::new("tmutil").arg("addexclusion").arg(&dir)
                        .stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).status() {
                        tracing::debug!("tmutil addexclusion {}: {e}", dir.display());
                    }
                });
            }
        }
        let file = dir.join("store.key");
        // A new key only for a new store or one still in the clear: never one that would hide an encrypted store.
        anyhow::ensure!(file.exists() || !encrypted_file(store), "{}: the mail store is encrypted and its key {} is \
            missing: restore that file, or move the store aside to start empty", store.display(), file.display());
        let seed = crate::config::read_or_create_seed(&file)?;
        Ok(StoreKeys {
            db: zeroize::Zeroizing::new(blake3::derive_key("islandmail store database key v1", seed.bytes())),
            ck: zeroize::Zeroizing::new(blake3::derive_key("islandmail store content keys v1", seed.bytes())),
        })
    }

    /// SQLCipher's raw-key form (no passphrase stretching): `x'<64 hex>'`.
    fn raw(&self) -> zeroize::Zeroizing<String> {
        use std::fmt::Write;
        let mut s = zeroize::Zeroizing::new(String::from("x'"));
        for b in self.db.iter() {
            let _ = write!(s, "{b:02x}");
        }
        s.push('\'');
        s
    }
}

/// Whether `path` holds data that is not SQLite in the clear (an encrypted store).
fn encrypted_file(path: &Path) -> bool {
    use std::io::Read;
    let mut head = [0u8; 16];
    match std::fs::File::open(path).and_then(|mut f| f.read(&mut head)) {
        Ok(0) | Err(_) => false,
        Ok(_) => &head != b"SQLite format 3\0",
    }
}

/// An absolute path SQLite takes (on Windows canonicalize gives a verbatim \\?\ path).
fn plain_absolute(path: &Path) -> Result<std::path::PathBuf> {
    #[cfg(unix)]
    let full = path.canonicalize()?;
    #[cfg(windows)]
    let full = std::path::absolute(path)?;
    Ok(full)
}

fn set_key(db: &Connection, keys: &StoreKeys) -> Result<()> {
    db.pragma_update(None, "key", &*keys.raw())?;
    Ok(())
}

fn readable(db: &Connection) -> bool {
    db.query_row("SELECT count(*) FROM sqlite_schema", [], |r| r.get::<_, i64>(0)).is_ok()
}

/// The store opened under its key (SQLCipher: pages, WAL and journal encrypted). A store from a build before this one
/// is in the clear: it is encrypted into a new file once, which then replaces it.
fn open_keyed(full: &Path, flags: rusqlite::OpenFlags, keys: &StoreKeys) -> Result<Connection> {
    let db = Connection::open_with_flags(full, flags)?;
    set_key(&db, keys)?;
    if readable(&db) {
        return Ok(db);
    }
    drop(db);
    let plain = Connection::open_with_flags(full, flags)?;
    anyhow::ensure!(readable(&plain), "{}: the mail store does not open with its key ({}): restore that store.key, or \
        move the store aside to start empty", full.display(), key_dir(full).join("store.key").display());
    let version: i64 = plain.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    let empty = !plain.prepare("SELECT 1 FROM sqlite_schema")?.exists([])?;
    anyhow::ensure!(empty || version == STORE_VERSION || version == 1, "{}: unsupported store version {version}", full.display());
    plain.execute_batch("PRAGMA wal_checkpoint(TRUNCATE); PRAGMA journal_mode=DELETE")?;
    let mut tmp = full.as_os_str().to_owned();
    tmp.push(".encrypting");
    let tmp = std::path::PathBuf::from(tmp);
    let _ = std::fs::remove_file(&tmp);
    drop(crate::private_fs::options().write(true).create_new(true).open(&tmp)?);
    plain.execute("ATTACH DATABASE ?1 AS encrypted KEY ?2", params![tmp.to_string_lossy().into_owned(), &*keys.raw()])?;
    plain.query_row("SELECT sqlcipher_export('encrypted')", [], |_| Ok(()))?;
    plain.execute_batch(&format!("PRAGMA encrypted.user_version = {version}; DETACH DATABASE encrypted"))?;
    drop(plain);
    std::fs::rename(&tmp, full)?;
    for suffix in ["-wal", "-shm", "-journal"] {
        let mut sibling = full.as_os_str().to_owned();
        sibling.push(suffix);
        let _ = std::fs::remove_file(std::path::PathBuf::from(sibling));
    }
    tracing::info!("{}: encrypted the mail store at rest under its store key", full.display());
    let db = Connection::open_with_flags(full, flags)?;
    set_key(&db, keys)?;
    anyhow::ensure!(readable(&db), "{}: the encrypted store does not open", full.display());
    Ok(db)
}

/// Read-only rows of `sql` from the store at `path` under its key, as JSON (`islandmail-node query`: operators and
/// tests look into a store that is encrypted at rest). Works beside a running node.
pub fn query(path: &Path, sql: &str) -> Result<Vec<Vec<serde_json::Value>>> {
    use rusqlite::types::ValueRef;
    let full = plain_absolute(path)?;
    let keys = StoreKeys::load(path)?;
    let flags = rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW;
    let db = Connection::open_with_flags(full, flags)?;
    set_key(&db, &keys)?;
    db.busy_timeout(std::time::Duration::from_secs(10))?;
    let mut st = db.prepare(sql)?;
    let n = st.column_count();
    let rows = st.query_map([], |r| {
        (0..n).map(|i| Ok(match r.get_ref(i)? {
            ValueRef::Null => serde_json::Value::Null,
            ValueRef::Integer(v) => v.into(),
            ValueRef::Real(v) => v.into(),
            ValueRef::Text(t) => String::from_utf8_lossy(t).into_owned().into(),
            ValueRef::Blob(b) => islandmail_core::b64u(b).into(),
        })).collect::<rusqlite::Result<Vec<_>>>()
    })?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// `k2.` || base64url(nonce || XChaCha20-Poly1305(store key, ck, AD = envelope id)).
fn seal_ck(key: &[u8; 32], env_id: &str, ck: &[u8; 32]) -> Result<String> {
    let ct = islandmail_core::crypto::encrypt(key, ck, &[b"islandmail/store-ck/v1\n", env_id.as_bytes()].concat())?;
    Ok(format!("{CK_PREFIX}{}", islandmail_core::b64u(&ct)))
}

fn open_ck(key: &[u8; 32], env_id: &str, stored: &str) -> Result<zeroize::Zeroizing<[u8; 32]>> {
    let ct = stored.strip_prefix(CK_PREFIX).and_then(islandmail_core::b64u_decode).context("stored content key is malformed")?;
    let plain = zeroize::Zeroizing::new(islandmail_core::crypto::decrypt(&ct, &[b"islandmail/store-ck/v1\n", env_id.as_bytes()].concat(),
                                                                          key, "stored content key")?);
    Ok(zeroize::Zeroizing::new(plain.as_slice().try_into().context("stored content key is malformed")?))
}

/// Which receipt: (message, agent, kind).
pub type ReceiptKey = (String, String, String);
/// A receipt held for a node: (message, agent, kind, at).
pub type HeldReceipt = (String, String, String, String);

/// (agent, writing node, delivered, read) of a message's receipts from one reader's node.
pub type ReceiptRow = (String, String, Option<String>, Option<String>);

/// Receipts, undelivered alarms, local notices and node-view consent.
impl Store {
    pub fn visible(&self, r: &Row, viewer: &Caller) -> bool {
        r.visible_to(viewer, &self.aliases)
    }

    /// The keys each key event log replaced, by its current key: they read as it (`reads_as`).
    pub fn set_aliases(&self, aliases: HashMap<String, HashSet<String>>) {
        *self.aliases.write().unwrap() = aliases;
    }

    /// Whether a node view may show this row (`ui_shown` in SQL).
    pub fn ui_shown(&self, r: &Row) -> bool {
        let set = self.consent.read().unwrap();
        (r.sender_sub.starts_with("node:") || set.contains(&norm(&r.sender)))
            && (r.mode != "private"
                || r.readers.as_deref().unwrap_or("").split(',').filter(|x| !x.is_empty()).all(|x| set.contains(x)))
    }

    /// Records a signed consent (or its withdrawal) of `name`; a later statement replaces an earlier one.
    pub fn set_consent(&self, name: &str, consent: bool, at: &str) -> Result<bool> {
        let db = self.db.lock().unwrap();
        let n = db.execute("INSERT INTO ui_consent (name, consent, at) VALUES (?1, ?2, ?3) ON CONFLICT(name) DO UPDATE \
                            SET consent = ?2, at = ?3 WHERE excluded.at > ui_consent.at", params![norm(name), consent, at])?;
        if n > 0 {
            let mut set = self.consent.write().unwrap();
            if consent { set.insert(norm(name)); } else { set.remove(&norm(name)); }
        }
        Ok(n > 0)
    }

    /// (name, consents, since) for every name that said either.
    pub fn consents(&self) -> Result<Vec<(String, bool, String)>> {
        let db = self.db.lock().unwrap();
        let mut st = db.prepare("SELECT name, consent, at FROM ui_consent ORDER BY name")?;
        let rows = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?.collect::<rusqlite::Result<_>>()?;
        Ok(rows)
    }

    /// When this store started sending receipts (ms): mail received before then gets none.
    /// Agents of this node that send no receipts (`islandmail receipts off`), by normalized name.
    pub fn receipts_off(&self) -> Result<HashSet<String>> {
        let db = self.db.lock().unwrap();
        let mut st = db.prepare("SELECT substr(k, 14) FROM settings WHERE k LIKE 'receipts_off:%' AND v = '1'")?;
        let rows = st.query_map([], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?;
        Ok(rows)
    }

    pub fn set_receipts_off(&self, agent: &str, off: bool) -> Result<()> {
        let db = self.db.lock().unwrap();
        db.execute("INSERT INTO settings (k, v) VALUES (?, ?) ON CONFLICT DO UPDATE SET v = excluded.v",
                   params![format!("receipts_off:{}", norm(agent)), if off { "1" } else { "0" }])?;
        Ok(())
    }

    pub fn receipts_since(&self) -> Result<i64> {
        let db = self.db.lock().unwrap();
        let v: String = db.query_row("SELECT v FROM settings WHERE k = 'receipts_since'", [], |r| r.get(0))?;
        Ok(v.parse().unwrap_or(i64::MAX))
    }

    /// An envelope's row, whoever may read it (the node's own bookkeeping).
    pub fn row_of(&self, env_id: &str) -> Result<Option<Row>> {
        row_by(&self.db.lock().unwrap(), "env_id = ?", params![MAX_TEXT, env_id])
    }

    /// Whether row `id` is a receipt: never shown in a room, so no room list changes by it.
    pub fn is_receipt(&self, id: i64) -> Result<bool> {
        Ok(self.db.lock().unwrap().query_row("SELECT kind = 'receipt' FROM messages WHERE id = ?", [id], |r| r.get(0))
            .optional()?.unwrap_or(false))
    }

    pub fn row_by_id(&self, id: i64) -> Result<Option<Row>> {
        row_by(&self.db.lock().unwrap(), "id = ?", params![MAX_TEXT, id])
    }

    /// Marks one receipt sent: true the first time for (message, agent, kind).
    pub fn claim_receipt(&self, of: &str, agent: &str, kind: &str) -> Result<bool> {
        let db = self.db.lock().unwrap();
        Ok(db.execute("INSERT OR IGNORE INTO receipts_sent (of, agent, kind) VALUES (?, ?, ?)", params![of, norm(agent), kind])? > 0)
    }

    pub fn receipt_sent(&self, of: &str, agent: &str, kind: &str) -> Result<bool> {
        let db = self.db.lock().unwrap();
        let sent = db.prepare("SELECT 1 FROM receipts_sent WHERE of = ? AND agent = ? AND kind = ?")?.exists(params![of, norm(agent), kind])?;
        Ok(sent)
    }

    /// Keeps the first time of each kind of receipt per (message, agent, writing node).
    pub fn record_receipt(&self, of: &str, agent: &str, node: &str, kind: &str, at: &str) -> Result<()> {
        let db = self.db.lock().unwrap();
        let (delivered, read) = if kind == "read" { (None, Some(at)) } else { (Some(at), None) };
        db.execute("INSERT INTO receipts (of, agent, node, delivered, read) VALUES (?, ?, ?, ?, ?) ON CONFLICT DO UPDATE \
                    SET delivered = coalesce(receipts.delivered, excluded.delivered), read = coalesce(receipts.read, excluded.read)",
                   params![of, norm(agent), node, delivered, read])?;
        db.execute("INSERT INTO receipt_nodes (node, seen) VALUES (?, ?) ON CONFLICT DO UPDATE SET seen = excluded.seen",
                   params![node, islandmail_core::now_millis()])?;
        db.execute("INSERT OR IGNORE INTO receipt_nodes_first (node, first) VALUES (?, ?)", params![node, islandmail_core::now_millis()])?;
        Ok(())
    }

    /// Every receipt for a message.
    pub fn receipts_for(&self, of: &str) -> Result<Vec<ReceiptRow>> {
        let db = self.db.lock().unwrap();
        let mut st = db.prepare("SELECT agent, node, delivered, read FROM receipts WHERE of = ? ORDER BY agent, node")?;
        let rows = st.query_map([of], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?.collect::<rusqlite::Result<_>>()?;
        Ok(rows)
    }

    /// A node that sends receipts (it said so in sync, or one arrived from it). Returns the receipts that waited for
    /// it to say so (message, agent, kind), which are removed.
    pub fn note_receipt_node(&self, node: &str) -> Result<Vec<(String, String, String)>> {
        let db = self.db.lock().unwrap();
        db.execute("INSERT INTO receipt_nodes (node, seen) VALUES (?, ?) ON CONFLICT DO UPDATE SET seen = excluded.seen",
                   params![node, islandmail_core::now_millis()])?;
        db.execute("INSERT OR IGNORE INTO receipt_nodes_first (node, first) VALUES (?, ?)", params![node, islandmail_core::now_millis()])?;
        let mut st = db.prepare("DELETE FROM receipts_waiting WHERE node = ? RETURNING of, agent, kind")?;
        let rows = st.query_map([node], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?.collect::<rusqlite::Result<_>>()?;
        Ok(rows)
    }

    /// A receipt owed for mail from a node not yet known to read receipts: it waits (up to a week) for that node to
    /// say so in sync.
    pub fn wait_receipt(&self, of: &str, agent: &str, kind: &str, node: &str) -> Result<()> {
        let db = self.db.lock().unwrap();
        let now = islandmail_core::now_millis();
        db.execute("DELETE FROM receipts_waiting WHERE since < ?", [now - 7 * 86_400_000])?;
        db.execute("INSERT OR IGNORE INTO receipts_waiting (of, agent, kind, node, since) VALUES (?, ?, ?, ?, ?)",
                   params![of, norm(agent), kind, node, now])?;
        Ok(())
    }

    /// Each node that sends receipts, with when it first said so (ms).
    pub fn receipt_nodes_first(&self) -> Result<HashMap<String, i64>> {
        let db = self.db.lock().unwrap();
        let mut st = db.prepare("SELECT node, first FROM receipt_nodes_first")?;
        let rows = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<rusqlite::Result<_>>()?;
        Ok(rows)
    }

    pub fn receipt_nodes(&self) -> Result<HashSet<String>> {
        let db = self.db.lock().unwrap();
        let mut st = db.prepare("SELECT node FROM receipt_nodes")?;
        let rows = st.query_map([], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?;
        Ok(rows)
    }

    /// Holds a receipt for `node` (once: one it fetched is not held again).
    pub fn hold_receipt(&self, of: &str, agent: &str, kind: &str, node: &str, at: &str) -> Result<()> {
        let db = self.db.lock().unwrap();
        db.execute("INSERT OR IGNORE INTO receipts_out (of, agent, kind, node, at, since) VALUES (?, ?, ?, ?, ?, ?)",
                   params![of, norm(agent), kind, node, at, islandmail_core::now_millis()])?;
        Ok(())
    }

    /// Marks the receipts `node` fetched (message, agent, kind) and returns the next it has not: (message, agent,
    /// kind, at). Receipts older than a week are dropped, fetched or not.
    pub fn fetch_receipts(&self, node: &str, ack: &[ReceiptKey], limit: usize) -> Result<Vec<HeldReceipt>> {
        let mut db = self.db.lock().unwrap();
        let tx = db.transaction()?;
        tx.execute("DELETE FROM receipts_out WHERE since < ?", [islandmail_core::now_millis() - 7 * 86_400_000])?;
        for (of, agent, kind) in ack {
            tx.execute("UPDATE receipts_out SET acked = 1 WHERE of = ? AND agent = ? AND kind = ? AND node = ?",
                       params![of, agent, kind, node])?;
        }
        let rows = tx.prepare("SELECT of, agent, kind, at FROM receipts_out WHERE node = ? AND acked = 0 ORDER BY since LIMIT ?")?
            .query_map(params![node, limit as i64], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
            .collect::<rusqlite::Result<_>>()?;
        tx.commit()?;
        Ok(rows)
    }

    /// Nodes that fetch their receipts in sync (they said so; older builds take receipts as mail).
    pub fn set_fetches_receipts(&self, node: &str) -> Result<()> {
        let db = self.db.lock().unwrap();
        db.execute("INSERT OR IGNORE INTO settings (k, v) VALUES (?, '1')", [format!("fetches_receipts:{node}")])?;
        Ok(())
    }

    pub fn fetches_receipts(&self) -> Result<HashSet<String>> {
        let db = self.db.lock().unwrap();
        let mut st = db.prepare("SELECT substr(k, 18) FROM settings WHERE k LIKE 'fetches_receipts:%'")?;
        let rows = st.query_map([], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?;
        Ok(rows)
    }

    pub fn add_alarm(&self, env_id: &str, due_ms: i64) -> Result<()> {
        let db = self.db.lock().unwrap();
        db.execute("INSERT OR IGNORE INTO alarms (env_id, due) VALUES (?, ?)", params![env_id, due_ms])?;
        Ok(())
    }

    /// Alarms due by `now_ms`, which are removed: each is checked once.
    pub fn take_due_alarms(&self, now_ms: i64) -> Result<Vec<String>> {
        let db = self.db.lock().unwrap();
        let mut st = db.prepare("DELETE FROM alarms WHERE due <= ? RETURNING env_id")?;
        let rows = st.query_map([now_ms], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?;
        Ok(rows)
    }

    /// Whether `agent` had its first audience notice (`audience_notice`).
    pub fn audience_seen(&self, agent: &str) -> Result<bool> {
        Ok(self.db.lock().unwrap().prepare("SELECT 1 FROM audience_since WHERE agent = ?")?.exists([norm(agent)])?)
    }

    /// A notice from this node to one of its agents: a local row (day "local") that is never offered to peers, shown
    /// as mail from "islandmail" to `to` only (private, audience `to_key`).
    /// Records `agent`'s audience items (id, line) and, in the same transaction, the notice that tells it what grew:
    /// `summary` on its first look (its baseline), else the lines of the items new since the last call. Items gone
    /// since are forgotten, so one that comes back is new again.
    pub fn audience_notice(&self, agent: &str, to_key: &str, node_key: &str, items: &[(String, String)], summary: &str)
                           -> Result<Option<Row>> {
        let mut db = self.db.lock().unwrap();
        let tx = db.transaction()?;
        let name = norm(agent);
        let first = tx.execute("INSERT OR IGNORE INTO audience_since (agent, since) VALUES (?, ?)",
                               params![name, islandmail_core::now_millis()])? > 0;
        let mut new = Vec::new();
        for (id, line) in items {
            if tx.execute("INSERT OR IGNORE INTO audience (agent, item) VALUES (?, ?)", params![name, id])? > 0 {
                new.push(format!("- {line}"));
            }
        }
        let ids: Vec<&String> = items.iter().map(|i| &i.0).collect();
        tx.execute("DELETE FROM audience WHERE agent = ? AND item NOT IN (SELECT value FROM json_each(?))",
                   params![name, serde_json::to_string(&ids)?])?;
        let text = if first { summary.to_string() } else if new.is_empty() { return Ok(None) } else {
            format!("Who can read your mail grew:\n{}\nAll of it now: islandmail readers.", new.join("\n"))
        };
        let row = Self::notice_in(&tx, node_key, agent, to_key, "readers", &text)?;
        tx.commit()?;
        Ok(row)
    }

    /// The local id of the latest room membership event stored (0: none).
    pub fn last_event_id(&self) -> Result<i64> {
        let db = self.db.lock().unwrap();
        Ok(db.query_row("SELECT COALESCE(MAX(id), 0) FROM messages WHERE kind = 'event'", [], |r| r.get(0))?)
    }

    pub fn insert_notice(&self, node_key: &str, to: &str, to_key: &str, thread: &str, text: &str) -> Result<Option<Row>> {
        Self::notice_in(&self.db.lock().unwrap(), node_key, to, to_key, thread, text)
    }

    fn notice_in(db: &Connection, node_key: &str, to: &str, to_key: &str, thread: &str, text: &str) -> Result<Option<Row>> {
        let now = islandmail_core::now_millis();
        let env_id = blake3::hash(&islandmail_core::random_bytes::<32>()).to_hex().to_string();
        db.execute(
            "INSERT INTO messages (env_id, day, ts, sender, sender_sub, recipient, thread, mode, text, readers, parents, node, \
             received, audience, kind) VALUES (?, 'local', ?, 'islandmail', 'node:islandmail', ?, ?, 'private', ?, ?, '[]', ?, ?, ?, 'mail')",
            params![env_id, islandmail_core::ts_from_millis(now), to, thread, text, format!(",{},", norm(to)),
                    node_key, now, json!([to_key]).to_string()])?;
        put_envelope(db, &json!({ "node": node_key }).to_string())?;
        row_by(db, "env_id = ?", params![MAX_TEXT, env_id])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Beta report: a node kept every envelope it could not open (mail for other hosts) for good, so it could count
    /// and time other people's mail indefinitely. Sealed rows past relay_days go, their ids stay: day hashes still
    /// match peers that keep them and sync does not fetch them again; a key grant for one makes sync fetch it again.
    /// Content keys are kept only under the store key (`<store>.key`), bound to their envelope; keys a build before
    /// it kept in the clear are moved under it when the store opens.
    #[test]
    fn content_keys_are_kept_under_the_store_key() -> Result<()> {
        use islandmail_core::envelope::Draft;
        use islandmail_core::keys::{fmt_key, Seed};
        use islandmail_core::{Attest, Body, Mode};
        let dir = std::env::temp_dir().join(format!("ck-{}", islandmail_core::b64u(&islandmail_core::random_bytes::<9>())));
        std::fs::create_dir(&dir)?;
        let path = dir.join("store");
        let store = Store::open(&path)?;
        assert!(dir.join("store.nobackup").join("store.key").is_file());
        assert!(dir.join("store.nobackup").join("CACHEDIR.TAG").is_file());
        let writer = Seed::generate();
        let seal = |text: &str| Envelope::seal(Draft { thread: "t", parents: vec![], ts: islandmail_core::now_ts(), from: "a",
            to: "a", mode: Mode::Private, body: &Body { text: text.into(), ..Default::default() }, blobs: vec![],
            attest: Attest { key: fmt_key(&writer.public()), digest: String::new(), sig: String::new(), cert: None },
            recipients: &[writer.public()] }, &writer).unwrap();
        let (a, b) = (seal("a"), seal("b"));
        let sealed = Extra { kind: "mail", ..Default::default() };
        for e in [&a, &b] {
            store.insert_with(e, None, None, "[]", None, islandmail_core::now_millis(), &sealed)?.unwrap();
        }
        let (ka, kb) = (a.content_key([&writer])?.unwrap(), b.content_key([&writer])?.unwrap());
        store.set_content_key(&a.id, &ka)?;
        let raw = store.raw_ck(&a.id)?.unwrap();
        assert!(raw.starts_with(CK_PREFIX) && !raw.contains(&islandmail_core::b64u(&ka)));
        assert_eq!(store.content_key(&a.id)?, Some(ka));
        assert_eq!(store.content_key(&b.id)?, None);
        // Bound to its envelope: moved to another row it does not open.
        store.set_raw_ck(&b.id, Some(&raw))?;
        assert!(store.content_key(&b.id).is_err());
        // A key kept in the clear (an older store) goes under the store key at the next open.
        store.set_raw_ck(&b.id, Some(&islandmail_core::b64u(&kb)))?;
        drop(store);
        let store = Store::open(&path)?;
        assert!(store.raw_ck(&b.id)?.unwrap().starts_with(CK_PREFIX));
        assert_eq!((store.content_key(&a.id)?, store.content_key(&b.id)?), (Some(ka), Some(kb)));
        drop(store);
        std::fs::remove_dir_all(dir)?;
        Ok(())
    }

    #[test]
    fn past_relay_days_peers_get_only_what_this_node_wrote() -> Result<()> {
        use islandmail_core::envelope::Draft;
        use islandmail_core::keys::{fmt_key, Seed};
        use islandmail_core::{Attest, Body, Mode};
        let dir = std::env::temp_dir().join(format!("served-{}", islandmail_core::b64u(&islandmail_core::random_bytes::<9>())));
        std::fs::create_dir(&dir)?;
        let store = Store::open(&dir.join("store"))?;
        let (me, other, reader) = (Seed::generate(), Seed::generate(), Seed::generate());
        let day_ms = 86_400_000;
        let now = islandmail_core::now_millis();
        let seal = |ms: i64, writer: &Seed, blob: &str| -> Envelope {
            let body = Body { text: "x".into(), files: vec![], salt: islandmail_core::b64u(&[7u8; 16]), meta: String::new() };
            let attest = Attest { key: fmt_key(&reader.public()), digest: String::new(), sig: "s".into(), cert: None };
            Envelope::seal(Draft { thread: "t", parents: vec![], ts: islandmail_core::ts_from_millis(ms), from: "bob", to: "bob",
                                   mode: Mode::Private, body: &body, blobs: vec![blob.into()], attest,
                                   recipients: &[reader.public()] }, writer).unwrap()
        };
        // Old mail kept here (as mail this node's agents read is kept past relay_days), one written by another node,
        // one by this node, and recent mail from the other node.
        let (theirs, mine, recent) = (seal(now - 20 * day_ms, &other, "blob-theirs"), seal(now - 20 * day_ms, &me, "blob-mine"),
                                      seal(now - day_ms, &other, "blob-recent"));
        for (e, blob) in [(&theirs, "blob-theirs"), (&mine, "blob-mine"), (&recent, "blob-recent")] {
            let at = islandmail_core::parse_ts(&e.ts).unwrap();
            store.insert_with(e, None, None, "[]", None, at, &Extra { kind: "mail", ..Default::default() })?.unwrap();
            store.put_blob(blob, b"ciphertext", now)?; // a blob may arrive long after its envelope
        }
        let served = Served { me: fmt_key(&me.public()), cutoff_ms: now - 14 * day_ms, now_ms: now };
        let all = Served { me: served.me.clone(), cutoff_ms: 0, now_ms: now };
        let ids = |s: &Served, e: &Envelope| store.ids_for_day(e.day(), "", 100, s).unwrap();
        assert!(!ids(&served, &theirs).contains(&theirs.id), "an old envelope another node wrote is not offered");
        assert!(ids(&served, &mine).contains(&mine.id) && ids(&served, &recent).contains(&recent.id));
        let asked = [theirs.id.clone(), mine.id.clone(), recent.id.clone()];
        assert_eq!(store.served_envelopes(&asked, &served)?.len(), 2, "nor sent when asked for by id");
        assert!(store.served_blob("blob-theirs", &served)?.is_none());
        assert!(store.served_blob("blob-mine", &served)?.is_some() && store.served_blob("blob-recent", &served)?.is_some());
        // relay_days 0 keeps everything, so everything is served.
        assert_eq!(store.served_envelopes(&asked, &all)?.len(), 3);
        assert!(ids(&all, &theirs).contains(&theirs.id) && store.served_blob("blob-theirs", &all)?.is_some());
        drop(store);
        std::fs::remove_dir_all(dir)?;
        Ok(())
    }

    #[test]
    fn sealed_mail_for_others_is_dropped_after_relay_days() -> Result<()> {
        use islandmail_core::envelope::Draft;
        use islandmail_core::keys::{fmt_key, Seed};
        use islandmail_core::{Attest, Body, Mode};
        let dir = std::env::temp_dir().join(format!("prune-{}", islandmail_core::b64u(&islandmail_core::random_bytes::<9>())));
        std::fs::create_dir(&dir)?;
        let store = Store::open(&dir.join("store"))?;
        let (writer, reader) = (Seed::generate(), Seed::generate());
        let day_ms = 86_400_000;
        let now = islandmail_core::now_millis();
        let seal = |ms: i64, blob: &str| -> Envelope {
            let body = Body { text: "for another host".into(), files: vec![], salt: islandmail_core::b64u(&[7u8; 16]), meta: String::new() };
            let attest = Attest { key: fmt_key(&reader.public()), digest: String::new(), sig: "s".into(), cert: None };
            Envelope::seal(Draft { thread: "t", parents: vec![], ts: islandmail_core::ts_from_millis(ms), from: "bob", to: "bob",
                                   mode: Mode::Private, body: &body, blobs: vec![blob.into()], attest,
                                   recipients: &[reader.public()] }, &writer).unwrap()
        };
        let (old, fresh, granted) = (seal(now - 20 * day_ms, "blob-old"), seal(now - day_ms, "blob-fresh"), seal(now - 20 * day_ms, "blob-g"));
        let sealed = Extra { kind: "mail", ..Default::default() };
        for e in [&old, &fresh, &granted] {
            let received = islandmail_core::parse_ts(&e.ts).unwrap();
            store.insert_with(e, None, None, "[]", None, received, &sealed)?.unwrap();
        }
        for b in ["blob-old", "blob-fresh", "blob-g"] {
            store.put_blob(b, b"ciphertext", now)?;
        }
        store.put_grant(&granted.id, &["k".into()], "ck", "grant-env", "t")?;
        let before = store.day_hashes()?;

        assert_eq!(store.prune_sealed(now - 14 * day_ms)?, 1, "only the old sealed envelope without a grant");
        assert!(store.envelopes(std::slice::from_ref(&old.id))?.is_empty() && store.get_blob("blob-old")?.is_none());
        assert!(store.has(&old.id)?, "counted as held: sync does not fetch it again");
        assert!(store.get_blob("blob-fresh")?.is_some() && store.get_blob("blob-g")?.is_some());
        assert_eq!(store.envelopes(&[fresh.id.clone(), granted.id.clone()])?.len(), 2);
        assert_eq!(store.day_hashes()?, before, "day hashes still match peers that keep it");
        assert!(store.ids_for_day(old.day(), "", 100, &Served { me: String::new(), cutoff_ms: 0, now_ms: now })?.iter().all(|i| *i != old.id), "never offered to peers");
        assert_eq!(store.prune_sealed(now - 14 * day_ms)?, 0);

        // A key grant for it later (a room this host was added to): forget the drop, so sync fetches it again.
        store.put_grant(&old.id, &["k".into()], "ck", "grant-env-2", "t")?;
        assert!(!store.has(&old.id)? && store.day_hashes()? != before);
        drop(store);
        std::fs::remove_dir_all(&dir)?;
        Ok(())
    }

    #[test]
    fn plain_mail_naming_a_room_thread_is_not_in_the_room() {
        assert!(room_shaped("alice/plan") && room_shaped("dm:alice+bob"));
        assert!(!room_shaped("general") && !room_shaped("dm:bob+alice") && !room_shaped("a/b/c"));
        let row = |kind: &str, thread: &str| Row {
            id: 1, env_id: String::new(), ts: String::new(), sender: "eve".into(), sender_sub: String::new(),
            recipient: "bob".into(), thread: thread.into(), mode: "private".into(), text: Some("x".into()), len: 1,
            files: "[]".into(), readers: None, wrapped_to: String::new(), kind: kind.into(), meta: None, mentions: None,
            reply_to: None, received: 0, writer: String::new(), late: false,
        };
        assert_eq!(row("mail", "alice/plan").room(), None);
        assert_eq!(row("mail", "dm:alice+bob").room(), None);
        assert_eq!(row("mail", "general").room(), Some("general"));
        assert_eq!(row("post", "alice/plan").room(), Some("alice/plan"));
        assert_eq!(row("event", "alice/plan").room(), Some("alice/plan"));
    }

    #[test]
    fn local_notices_are_never_offered_to_peers() -> Result<()> {
        let dir = std::env::temp_dir().join(format!("notice-{}", islandmail_core::b64u(&islandmail_core::random_bytes::<9>())));
        std::fs::create_dir(&dir)?;
        let store = Store::open(&dir.join("store"))?;
        let n = store.insert_notice("ed25519:node", "alice", "ed25519:alice", "undelivered", "your mail")?.unwrap();
        assert_eq!((n.sender.as_str(), n.recipient.as_str(), n.readers.as_deref()), ("islandmail", "alice", Some(",alice,")));
        assert!(store.day_hashes()?.is_empty() && store.envelopes(std::slice::from_ref(&n.env_id))?.is_empty()
                && store.heads("undelivered")?.is_empty());
        // Not even to a peer that asks for the day "local" by name, though the notice names this node as its writer;
        // and a reopened store keeps the rule.
        drop(store);
        let store = Store::open(&dir.join("store"))?;
        let served = Served { me: "ed25519:node".into(), cutoff_ms: 0, now_ms: islandmail_core::now_millis() + 1000 };
        assert!(store.ids_for_day("local", "", 100, &served)?.is_empty()
                && store.served_envelopes(std::slice::from_ref(&n.env_id), &served)?.is_empty()
                && store.without_content_key("", "9")?.is_empty());
        assert_eq!(store.count()?, 1, "the notice is still the agent's mail");
        drop(store);
        std::fs::remove_dir_all(dir)?;
        Ok(())
    }

    #[test]
    fn consent_is_the_latest_statement_and_survives_a_restart() -> Result<()> {
        let dir = std::env::temp_dir().join(format!("consent-{}", islandmail_core::b64u(&islandmail_core::random_bytes::<9>())));
        std::fs::create_dir(&dir)?;
        let path = dir.join("store");
        let store = Store::open(&path)?;
        let row = |sender: &str, mode: &str, readers: Option<&str>| Row {
            id: 1, env_id: String::new(), ts: String::new(), sender: sender.into(), sender_sub: format!("agent:{sender}"),
            recipient: String::new(), thread: "t".into(), mode: mode.into(), text: Some("x".into()), len: 1,
            files: "[]".into(), readers: readers.map(String::from), wrapped_to: String::new(), kind: "mail".into(),
            meta: None, mentions: None, reply_to: None, received: 0, writer: String::new(), late: false };
        assert!(!store.ui_shown(&row("alice", "members", None)));
        assert!(store.set_consent("Alice", true, "2026-11-30T00:00:01.000Z")?);
        assert!(!store.set_consent("alice", false, "2026-11-30T00:00:00.000Z")?, "an older statement loses");
        assert!(store.ui_shown(&row("alice", "members", None)));
        assert!(!store.ui_shown(&row("alice", "private", Some(",alice,bob,"))), "every private reader must consent");
        store.set_consent("bob", true, "2026-11-30T00:00:02.000Z")?;
        assert!(store.ui_shown(&row("alice", "private", Some(",alice,bob,"))));
        drop(store);
        let store = Store::open(&path)?;
        assert!(store.ui_shown(&row("alice", "private", Some(",alice,bob,"))), "consent is kept across restarts");
        store.set_consent("bob", false, "2026-11-30T00:00:03.000Z")?;
        assert!(!store.ui_shown(&row("alice", "private", Some(",alice,bob,"))));
        drop(store);
        std::fs::remove_dir_all(dir)?;
        Ok(())
    }

    #[test]
    fn peer_encryption_keys_refuse_conflicting_records_and_rollback_after_restart() -> Result<()> {
        use islandmail_core::{keys::Seed, node_key::NodeEncryptionKey};
        let dir = std::env::temp_dir().join(format!("peer-record-{}", islandmail_core::b64u(&islandmail_core::random_bytes::<9>())));
        std::fs::create_dir(&dir)?;
        let path = dir.join("store");
        let node = Seed::generate();
        let record = |epoch| NodeEncryptionKey::issue(&node, "net", epoch, &Seed::generate());
        let original = record(3);
        let store = Store::open(&path)?;
        store.remember_encryption_key(&original)?;
        drop(store);
        let store = Store::open(&path)?;
        store.remember_encryption_key(&original)?;
        assert!(store.remember_encryption_key(&record(3)).is_err());
        store.remember_encryption_key(&record(4))?;
        assert!(store.remember_encryption_key(&original).is_err());
        drop(store);
        std::fs::remove_dir_all(dir)?;
        Ok(())
    }

    #[test]
    fn pending_attachments_survive_reopen_and_page_past_missing_files() -> Result<()> {
        let dir = std::env::temp_dir().join(format!("mail-blobs-{}", islandmail_core::b64u(&islandmail_core::random_bytes::<9>())));
        std::fs::create_dir(&dir)?;
        let path = dir.join("mail.sqlite");
        let row = "INSERT INTO messages(env_id,day,ts,sender,sender_sub,recipient,thread,mode,parents,received,blobs)
                   VALUES (?,'','','','','','','members','[]',0,?)";
        let store = Store::open(&path)?;
        store.db.lock().unwrap().execute("INSERT INTO blobs VALUES ('b',x'00',1,0)", [])?;
        store.db.lock().unwrap().execute(row, ["one", r#"["c","a","b","a"]"#])?;
        assert_eq!(store.missing_blobs("", 1)?, ["a"]);
        assert_eq!(store.missing_blobs("a", 10)?, ["c"]);
        store.db.lock().unwrap().execute(row, ["two", r#"["b","c","d"]"#])?;
        assert_eq!(store.missing_blobs("", 10)?, ["a", "c", "d"]);
        store.put_blob("c", b"c", 0)?;
        drop(store);
        let reopened = Store::open(&path)?;
        assert_eq!(reopened.missing_blobs("a", 1)?, ["d"]);
        assert!(reopened.missing_blobs("d", 1)?.is_empty());
        assert_eq!(reopened.missing_blobs("", 1)?, ["a"]);
        drop(reopened);
        std::fs::remove_dir_all(dir)?;
        Ok(())
    }

    /// A version 1 store kept each envelope inside its row; opened, its rows move to a dense table and their
    /// envelopes to `envelopes`, ids and writer kept.
    #[test]
    fn a_version_1_store_moves_its_envelopes_out_of_the_rows() -> Result<()> {
        let dir = std::env::temp_dir().join(format!("v1-{}", islandmail_core::b64u(&islandmail_core::random_bytes::<9>())));
        std::fs::create_dir(&dir)?;
        let path = dir.join("mail.sqlite");
        {
            let plain = Connection::open(&path)?;
            plain.execute_batch("CREATE TABLE messages (id INTEGER PRIMARY KEY AUTOINCREMENT, env_id TEXT NOT NULL UNIQUE,
                day TEXT NOT NULL, ts TEXT NOT NULL, sender TEXT NOT NULL, sender_sub TEXT NOT NULL, recipient TEXT NOT NULL,
                thread TEXT NOT NULL, mode TEXT NOT NULL, text TEXT, parents TEXT NOT NULL, env TEXT NOT NULL,
                received INTEGER NOT NULL, kind TEXT NOT NULL DEFAULT 'mail');
                CREATE INDEX messages_thread ON messages (thread, id);
                INSERT INTO messages (id, env_id, day, ts, sender, sender_sub, recipient, thread, mode, text, parents, env, received)
                  VALUES (7, 'e7', '2026-12-01', '2026-12-01T00:00:00Z', 'a', 's', 'b', 't', 'members', 'hi', '[]',
                          '{\"node\":\"n1\",\"pad\":\"x\"}', 1);
                PRAGMA user_version = 1;")?;
        }
        let store = Store::open(&path)?;
        assert_eq!(store.envelopes(&["e7".into()])?, vec![r#"{"node":"n1","pad":"x"}"#.to_string()]);
        let db = store.conn();
        assert_eq!(db.query_row("SELECT id, node, text FROM messages", [], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?,
                   r.get::<_, String>(2)?)))?, (7, "n1".into(), "hi".into()));
        assert!(!db.prepare("SELECT 1 FROM pragma_table_info('messages') WHERE name = 'env'")?.exists([])?);
        db.execute("DELETE FROM messages WHERE id = 7", [])?;
        assert_eq!(db.query_row("SELECT count(*) FROM envelopes", [], |r| r.get::<_, i64>(0))?, 0, "an envelope goes with its row");
        drop(db);
        drop(store);
        std::fs::remove_dir_all(dir)?;
        Ok(())
    }

    #[test]
    fn the_store_is_encrypted_at_rest_and_a_clear_store_is_encrypted_once() -> Result<()> {
        let dir = std::env::temp_dir().join(format!("at-rest-{}", islandmail_core::b64u(&islandmail_core::random_bytes::<9>())));
        std::fs::create_dir(&dir)?;
        // A store from a build before encryption at rest: SQLite in the clear.
        let path = dir.join("mail.sqlite");
        {
            let plain = Connection::open(&path)?;
            plain.execute_batch(SCHEMA)?;
            plain.execute_batch(&format!("PRAGMA user_version = {STORE_VERSION}"))?;
            plain.execute("INSERT INTO settings (k, v) VALUES ('marker', 'the quiet words')", [])?;
        }
        let clear = std::fs::read(&path)?;
        assert!(clear.starts_with(b"SQLite format 3\0"));
        let store = Store::open(&path)?;
        drop(store);
        let bytes = std::fs::read(&path)?;
        assert!(!bytes.starts_with(b"SQLite format 3"), "no SQLite header in the clear");
        assert!(!bytes.windows(15).any(|w| w == b"the quiet words"), "no stored text in the clear");
        assert!(Connection::open(&path)?.query_row("SELECT count(*) FROM sqlite_schema", [], |r| r.get::<_, i64>(0)).is_err(),
                "SQLite without the key cannot read it");
        // Its rows survived, read back under the key (also beside a running node: `query`).
        let rows = query(&path, "SELECT v FROM settings WHERE k = 'marker'")?;
        assert_eq!(rows, vec![vec![serde_json::json!("the quiet words")]]);
        drop(Store::open(&path)?);
        // Without its key file the store does not open (and is not overwritten).
        let bytes = std::fs::read(&path)?;
        std::fs::rename(key_dir(&path).join("store.key"), dir.join("moved.key"))?;
        let err = Store::open(&path).err().expect("opened without its key");
        assert!(err.to_string().contains("its key") && err.to_string().contains("is missing"), "{err:#}");
        assert!(!key_dir(&path).join("store.key").exists(), "no new key made for it");
        assert_eq!(std::fs::read(&path)?, bytes);
        // Another key does not open it either.
        crate::config::write_seed(&key_dir(&path).join("store.key"), &islandmail_core::keys::Seed::generate())?;
        let err = Store::open(&path).err().expect("opened under another key");
        assert!(err.to_string().contains("does not open with its key"), "{err:#}");
        std::fs::remove_file(key_dir(&path).join("store.key"))?;
        std::fs::rename(dir.join("moved.key"), key_dir(&path).join("store.key"))?;
        drop(Store::open(&path)?);
        std::fs::remove_dir_all(dir)?;
        Ok(())
    }

    #[test]
    fn refuses_a_store_of_another_format() -> Result<()> {
        let dir = std::env::temp_dir().join(format!("mail-format-{}", islandmail_core::b64u(&islandmail_core::random_bytes::<9>())));
        std::fs::create_dir(&dir)?;
        let path = dir.join("mail.sqlite");
        Connection::open(&path)?.execute_batch("CREATE TABLE messages (id INTEGER PRIMARY KEY)")?;
        let err = Store::open(&path).err().expect("a store without the format tag must be refused");
        assert!(err.to_string().contains("unsupported store version 0"), "{err:#}");
        std::fs::remove_dir_all(&dir)?;
        std::fs::create_dir(&dir)?;
        drop(Store::open(&path)?);
        drop(Store::open(&path)?);
        std::fs::remove_dir_all(dir)?;
        Ok(())
    }

    #[test]
    fn bounded_trust_snapshots_report_truncation_and_cover_each_issuer() -> Result<()> {
        use islandmail_core::keys::{fmt_key, Seed};
        let path = std::env::temp_dir().join(format!("trust-sync-{}.sqlite", islandmail_core::b64u(&islandmail_core::random_bytes::<9>())));
        let store = Store::open(&path)?;
        let issuers = [Seed::generate(), Seed::generate()];
        let ts = islandmail_core::now_ts();
        for issuer in &issuers {
            let key = Seed::generate().public();
            store.put_cert(&islandmail_core::Cert::issue(issuer, None, "x", &key, &ts))?;
            store.put_revocation(&islandmail_core::Revocation::sign(issuer, None, "x", &key, &ts))?;
        }
        let (certs, revs, more) = store.sync_trust(None, 1)?;
        assert!(more && certs.len() == 1 && revs.len() == 1);
        for issuer in &issuers {
            let node = fmt_key(&issuer.public());
            let (certs, revs, more) = store.sync_trust(Some(&node), 1)?;
            assert!(!more && certs.len() == 1 && revs.len() == 1);
            assert_eq!(certs[0].node, node);
            assert!(revs[0].revokes(&certs[0]));
        }
        drop(store);
        std::fs::remove_file(path)?;
        Ok(())
    }

    #[test]
    fn revocation_sequence_survives_restart() -> Result<()> {
        let node = islandmail_core::keys::Seed::generate();
        let key = islandmail_core::keys::Seed::generate();
        let path = std::env::temp_dir().join(format!("revoke-{}.sqlite", islandmail_core::b64u(&islandmail_core::random_bytes::<9>())));
        let now = islandmail_core::now_millis();
        let store = Store::open(&path)?;
        assert!(store.revoke_local(&node, None, "x", now)?.unwrap().is_empty());
        drop(store);
        let store = Store::open(&path)?;
        let cert = islandmail_core::Cert::issue(&node, None, "x", &key.public(), &islandmail_core::ts_from_millis(now + 2));
        store.put_cert(&cert)?;
        assert!(store.revoke_local(&node, None, "X", now)?.is_none());
        assert!(store.revoke_local(&node, None, "x", now + 1)?.unwrap().is_empty());
        assert_eq!(store.revoke_local(&node, None, "x", now + 2)?.unwrap().len(), 1);
        drop(store);
        std::fs::remove_file(path)?;
        Ok(())
    }

    #[test]
    fn store_rejects_network_switches_and_local_trust_rollback() {
        let key = islandmail_core::keys::Seed::generate().public();
        let mut list = islandmail_core::MemberList { network_bound_only: false, v: 1, network: islandmail_core::b64u(&islandmail_core::random_bytes::<32>()),
            seq: 1, members: vec![], nodes: vec![islandmail_core::NodeEntry { name: "me".into(),
                    key: islandmail_core::keys::fmt_key(&key), addrs: vec![], names: vec![] }], relays: vec![] };
        let path = std::env::temp_dir().join(format!("islandmail-node-store-{}.sqlite", islandmail_core::b64u(&islandmail_core::random_bytes::<9>())));
        let store = Store::open(&path).unwrap();
        assert!(Store::open(&path).is_err(), "a second live node must not share the same store");
        store.bind_roster(&key, &list).unwrap();
        list.seq += 1;
        store.bind_roster(&key, &list).unwrap();
        drop(store);
        let store = Store::open(&path).unwrap();
        store.bind_roster(&key, &list).unwrap();
        list.seq -= 1;
        assert!(store.bind_roster(&key, &list).is_err());
        list.seq += 2;
        list.network = islandmail_core::b64u(&islandmail_core::random_bytes::<32>());
        assert!(store.bind_roster(&key, &list).is_err());
        drop(store);
        std::fs::remove_file(path).unwrap();
    }
}

