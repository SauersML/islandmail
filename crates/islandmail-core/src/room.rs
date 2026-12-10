//! Rooms. Every thread is a room: a plain thread name is an open room, `creator/name` is a room its creator made
//! (open or private), and `dm:a+b` is the private room of two agents. Room facts travel inside message bodies as a
//! signed `meta` object (covered by the sender's digest): membership events, mentions, replies and key grants.
//! Nodes never enforce membership; each folds the events it can read into the state below, the same way everywhere.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{anyhow, bail, ensure, Result};
use serde::{Deserialize, Serialize};

use crate::addr::norm;

/// Most key grants one message carries, and most mentions.
pub const MAX_GRANTS: usize = 1000;
pub const MAX_MENTIONS: usize = 32;
pub const MAX_META: usize = 256 * 1024;
pub const MAX_TOPIC: usize = 300;
pub const MAX_ROOM_MEMBERS: usize = 200;

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub enum History {
    /// A member who joins can read the room's earlier messages (the adder sends key grants).
    #[default]
    #[serde(rename = "full")]
    Full,
    /// Only what is sent after joining.
    #[serde(rename = "since-join")]
    SinceJoin,
}

impl History {
    pub fn as_str(&self) -> &'static str {
        match self {
            History::Full => "full",
            History::SinceJoin => "since-join",
        }
    }
}

/// A membership event, carried in a room message's meta.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(tag = "op", rename_all = "lowercase")]
pub enum Event {
    Create {
        #[serde(default)]
        private: bool,
        #[serde(default)]
        history: History,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        topic: String,
        /// Members besides the creator.
        #[serde(default)]
        members: Vec<String>,
    },
    Add { members: Vec<String> },
    Leave {},
    Remove { members: Vec<String> },
    Topic { topic: String },
    /// The creator's word on its members' keys and home nodes, for hosts that do not trust those nodes: such a host
    /// accepts mail in this room (and nowhere else) written by a listed node for its listed agent. The latest vouch
    /// replaces earlier ones; membership still comes from the other events.
    Vouch { members: Vec<VouchEntry> },
}

/// One vouched member: its name, sub and key, and the nodes that write for it.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct VouchEntry {
    pub name: String,
    pub sub: String,
    pub key: String,
    pub nodes: Vec<String>,
}

/// Most nodes one vouched member lists.
pub const MAX_VOUCH_NODES: usize = 8;

impl Event {
    /// Names this event brings into the room (they receive the event itself).
    pub fn added(&self) -> &[String] {
        match self {
            Event::Create { members, .. } | Event::Add { members } => members,
            _ => &[],
        }
    }

    fn rank(&self) -> u8 {
        match self {
            Event::Create { .. } => 0,
            Event::Add { .. } | Event::Topic { .. } | Event::Vouch { .. } => 1,
            Event::Leave {} | Event::Remove { .. } => 2,
        }
    }
}

/// One re-wrapped content key: the envelope it opens and the key (b64url, 32 bytes).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct GrantItem {
    pub env: String,
    pub ck: String,
}

/// The signed room fields of a message body. Absent fields stay out of the JSON.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Default)]
#[serde(deny_unknown_fields)]
pub struct Meta {
    /// The room this message was posted in (equal to the envelope's thread).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub room: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mentions: Vec<String>,
    /// Envelope id of the message this one answers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply_to: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event: Option<Event>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub grant: Vec<GrantItem>,
    /// A receipt: the recipient's signed word that message `of` reached its node or was shown to it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt: Option<Receipt>,
    /// The sender's consent (true) or its withdrawal (false) to show its mail on its node owners' read-only view.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ui_consent: Option<bool>,
    /// Additive signed fields: covered by the sender's digest like the rest of meta, and keys a reader does not know
    /// are ignored, so a later release adds a field here without a new envelope version.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub ext: std::collections::BTreeMap<String, serde_json::Value>,
}

/// What a receipt says: `delivered` (the message reached the recipient's node) or `read` (it was shown to the
/// recipient: read or fetched by it, or pushed into its host's turn), and when.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    pub of: String,
    pub kind: String,
    pub at: String,
}

impl Meta {
    pub fn is_empty(&self) -> bool {
        *self == Meta::default()
    }

    /// Parse and bound a meta string (the exact bytes the sender signed). Empty: no meta.
    pub fn parse(raw: &str) -> Result<Meta> {
        if raw.is_empty() {
            return Ok(Meta::default());
        }
        ensure!(raw.len() <= MAX_META, "meta is over {MAX_META} bytes");
        let m: Meta = serde_json::from_str(raw).map_err(|e| anyhow!("invalid meta: {e}"))?;
        ensure!(!m.is_empty(), "empty meta must be omitted");
        if let Some(r) = &m.room {
            ensure!(valid_room_id(r), "invalid room id");
        }
        ensure!(m.mentions.len() <= MAX_MENTIONS && m.mentions.iter().all(|n| crate::cert::valid_name(n)), "invalid mentions");
        if let Some(r) = &m.reply_to {
            ensure!(crate::envelope::is_id(r), "reply_to must be an envelope id");
        }
        if let Some(r) = &m.receipt {
            ensure!(crate::envelope::is_id(&r.of), "a receipt names an envelope id");
            ensure!(r.kind == "delivered" || r.kind == "read", "a receipt is delivered or read");
            ensure!(crate::parse_ts(&r.at).is_some(), "a receipt has a time");
        }
        let special = usize::from(m.receipt.is_some()) + usize::from(m.ui_consent.is_some());
        ensure!(special == 0 || (special == 1 && m.room.is_none() && m.event.is_none() && m.grant.is_empty()
                                 && m.reply_to.is_none() && m.mentions.is_empty()),
                "a receipt or a consent is a message of its own");
        ensure!(m.ext.keys().all(|k| !k.is_empty() && k.len() <= 64 && k.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')),
                "ext keys are lowercase names");
        ensure!(m.grant.len() <= MAX_GRANTS, "at most {MAX_GRANTS} key grants per message");
        for g in &m.grant {
            ensure!(crate::envelope::is_id(&g.env), "grant names an invalid envelope id");
            ensure!(crate::b64u_decode(&g.ck).is_some_and(|k| k.len() == 32), "grant key must be 32 bytes");
        }
        if let Some(e) = &m.event {
            ensure!(m.room.is_some() && m.grant.is_empty(), "a membership event belongs to a room post");
            let names = match e {
                Event::Create { members, topic, .. } => {
                    ensure!(topic.chars().count() <= MAX_TOPIC, "topic is too long");
                    members.as_slice()
                }
                Event::Add { members } | Event::Remove { members } => {
                    ensure!(!members.is_empty(), "name at least one member");
                    members.as_slice()
                }
                Event::Topic { topic } => {
                    ensure!(topic.chars().count() <= MAX_TOPIC, "topic is too long");
                    &[]
                }
                Event::Leave {} => &[],
                Event::Vouch { members } => {
                    ensure!(members.len() <= MAX_ROOM_MEMBERS, "invalid member names");
                    for v in members {
                        ensure!(crate::cert::valid_name(&v.name), "invalid member names");
                        ensure!(crate::cert::valid_sub(&v.sub), "invalid vouched sub");
                        ensure!(crate::keys::parse_key(&v.key).is_ok(), "invalid vouched key");
                        ensure!((1..=MAX_VOUCH_NODES).contains(&v.nodes.len())
                                && v.nodes.iter().all(|n| crate::keys::parse_key(n).is_ok()), "invalid vouched nodes");
                    }
                    &[]
                }
            };
            ensure!(names.len() <= MAX_ROOM_MEMBERS && names.iter().all(|n| crate::cert::valid_name(n)), "invalid member names");
        }
        Ok(m)
    }
}

/// A room id: a thread name (open room), `creator/name`, or a DM id.
pub fn valid_room_id(id: &str) -> bool {
    !id.is_empty() && id.chars().count() <= 100 && !id.chars().any(|c| c.is_control())
}

/// The DM room of two agents; the same whichever of them asks.
pub fn dm_id(a: &str, b: &str) -> String {
    let (a, b) = (norm(a), norm(b));
    let (x, y) = if a <= b { (a, b) } else { (b, a) };
    format!("dm:{x}+{y}")
}

pub fn dm_pair(id: &str) -> Option<(String, String)> {
    let (a, b) = id.strip_prefix("dm:")?.split_once('+')?;
    (crate::cert::valid_name(a) && crate::cert::valid_name(b) && dm_id(a, b) == id).then(|| (a.to_string(), b.to_string()))
}

/// The creator part of `creator/name`.
pub fn creator_of(id: &str) -> Option<&str> {
    let (c, name) = id.split_once('/')?;
    (crate::cert::valid_name(c) && crate::cert::valid_name(name)).then_some(c)
}

/// `to` of a room post that is not a DM: it addresses no agent, so only mentions wake anyone.
pub fn room_to(id: &str) -> String {
    if id.chars().all(|c| c.is_ascii_alphanumeric() || "._:/+-@".contains(c)) && id.len() <= 100 {
        format!("room:{id}")
    } else {
        "room:".into()
    }
}

/// Whether the text makes a whole-room call: "@room" (any case) at the start of a line, after spaces or tabs, and
/// not the start of a longer name. Written anywhere else ("no need to @room for this") it calls nobody.
pub fn room_call(text: &str) -> bool {
    let name_char = |c: char| c.is_ascii_alphanumeric() || c == '_' || c == '.' || c == '-';
    text.lines().any(|line| {
        let l = line.trim_start_matches([' ', '\t']);
        match l.get(..5) {
            Some(head) if head.eq_ignore_ascii_case("@room") => {
                let rest: String = l[5..].chars().take_while(|c| name_char(*c)).collect();
                rest.trim_end_matches(['.', '-']).is_empty()
            }
            _ => false,
        }
    })
}

/// The mentions of a post with a whole-room call: the names written directly, then the room's current members but
/// the sender, up to MAX_MENTIONS. "room" is never a name.
pub fn expand_room_call(direct: Vec<String>, members: &[String], sender: &str) -> Vec<String> {
    let sender = sender.to_lowercase();
    let mut all: Vec<String> = direct.into_iter().filter(|n| n != "room").collect();
    for n in members.iter().map(|n| n.to_lowercase()) {
        if all.len() >= MAX_MENTIONS {
            break;
        }
        if n == "room" || n == sender || all.contains(&n) || !crate::cert::valid_name(&n) {
            continue;
        }
        all.push(n);
    }
    all
}

/// The names in a room post's mentions not written in its text ("room_mentions" in message JSON): those an @room call
/// added, and any a sender listed in raw room fields. A harness tells them from names written directly. Read from the
/// signed text and mentions, compared case-insensitively; nothing extra goes on the wire.
pub fn room_mentions(meta: &Meta, text: &str) -> Vec<String> {
    if meta.room.is_none() {
        return Vec::new();
    }
    let written = mentions_in(text);
    meta.mentions.iter().filter(|n| !written.contains(&crate::addr::norm(n))).cloned().collect()
}

/// `@name` mentions in text, normalized, at most MAX_MENTIONS.
pub fn mentions_in(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let chars: Vec<char> = text.chars().collect();
    let word = |c: char| c.is_ascii_alphanumeric() || c == '_';
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '@' && (i == 0 || !(word(chars[i - 1]) || chars[i - 1] == '@')) {
            let mut j = i + 1;
            while j < chars.len() && (word(chars[j]) || chars[j] == '.' || chars[j] == '-') {
                j += 1;
            }
            let name: String = chars[i + 1..j].iter().collect::<String>().trim_end_matches(['.', '-']).to_lowercase();
            if crate::cert::valid_name(&name) && !out.contains(&name) && out.len() < MAX_MENTIONS {
                out.push(name);
            }
            i = j;
        } else {
            i += 1;
        }
    }
    out
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Open,
    Private,
    Dm,
}

/// What a node knows of a room from the events it can read.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct State {
    pub id: String,
    pub kind: Kind,
    pub creator: Option<String>,
    pub history: History,
    pub topic: String,
    /// Current members (normalized name) and when each (last) joined.
    pub members: BTreeMap<String, String>,
    /// Earlier members who left or were removed.
    pub former: BTreeSet<String>,
    /// Whether a create event was seen (namespaced rooms exist only after one).
    pub created: bool,
}

impl State {
    pub fn is_member(&self, name: &str) -> bool {
        self.members.contains_key(&norm(name))
    }

    pub fn private(&self) -> bool {
        self.kind != Kind::Open
    }
}

/// One readable event: (envelope id, ts, sender, event).
pub struct Folded<'a> {
    pub id: &'a str,
    pub ts: &'a str,
    pub from: &'a str,
    pub event: &'a Event,
}

/// Fold a room's events in time order; at the same timestamp a leave or remove comes after an add (it wins).
/// Unauthorized events are skipped: any member adds (anyone, in an open room), a member leaves, the creator
/// removes others, a member sets the topic.
pub fn fold(id: &str, events: &mut [Folded<'_>]) -> State {
    if let Some((a, b)) = dm_pair(id) {
        let members = [(a, String::new()), (b, String::new())].into_iter().collect();
        return State { id: id.into(), kind: Kind::Dm, creator: None, history: History::Full, topic: String::new(),
                       members, former: BTreeSet::new(), created: true };
    }
    let creator = creator_of(id).map(norm);
    let mut s = State { id: id.into(), kind: Kind::Open, creator: creator.clone(), history: History::Full,
                        topic: String::new(), members: BTreeMap::new(), former: BTreeSet::new(), created: creator.is_none() };
    events.sort_by(|x, y| (x.ts, x.event.rank(), x.id).cmp(&(y.ts, y.event.rank(), y.id)));
    for e in events.iter() {
        let from = norm(e.from);
        let member = s.members.contains_key(&from);
        let may_write = member || s.kind == Kind::Open;
        match e.event {
            Event::Create { private, history, topic, members } => {
                if s.created || creator.as_deref() != Some(from.as_str()) {
                    continue;
                }
                s.created = true;
                s.kind = if *private { Kind::Private } else { Kind::Open };
                s.history = *history;
                s.topic.clone_from(topic);
                for m in std::iter::once(&from).chain(members.iter()) {
                    s.members.insert(norm(m), e.ts.to_string());
                }
            }
            _ if !s.created => {}
            Event::Add { members } => {
                if !may_write {
                    continue;
                }
                for m in members {
                    let m = norm(m);
                    s.former.remove(&m);
                    s.members.entry(m).or_insert_with(|| e.ts.to_string());
                }
            }
            Event::Leave {} => {
                if s.members.remove(&from).is_some() {
                    s.former.insert(from);
                }
            }
            Event::Remove { members } => {
                for m in members {
                    let m = norm(m);
                    if (m == from || s.creator.as_deref() == Some(from.as_str())) && s.members.remove(&m).is_some() {
                        s.former.insert(m);
                    }
                }
            }
            Event::Topic { topic } => {
                if may_write {
                    s.topic.clone_from(topic);
                }
            }
            // Read by the node (`vouched`), not part of membership.
            Event::Vouch { .. } => {}
        }
    }
    s
}

/// Who a new room post goes to. `state`: the room as this node folds it (None: no events here). Returns
/// (private, member names to wrap to; None means every member key of the network).
pub fn plan(id: &str, state: Option<&State>, from: &str, event: Option<&Event>) -> Result<(bool, Option<Vec<String>>)> {
    ensure!(valid_room_id(id), "invalid room id");
    if let Some((a, b)) = dm_pair(id) {
        ensure!(event.is_none(), "a DM has no membership events");
        ensure!(norm(from) == a || norm(from) == b, "this DM belongs to {a} and {b}");
        return Ok((true, Some(vec![a, b])));
    }
    if id.starts_with("dm:") {
        bail!("a DM id is dm:NAME+NAME, sorted and in lower case");
    }
    let from_n = norm(from);
    if let Some(Event::Create { private, members, .. }) = event {
        let creator = creator_of(id).ok_or_else(|| anyhow!("a new room is named CREATOR/NAME"))?;
        ensure!(norm(creator) == from_n, "only {creator} can create {id}");
        ensure!(state.is_none_or(|s| !s.created), "{id} already exists");
        let mut names: Vec<String> = std::iter::once(from_n).chain(members.iter().map(|m| norm(m))).collect();
        names.sort();
        names.dedup();
        return Ok((*private, private.then_some(names)));
    }
    let state = match state {
        Some(s) if s.created => s,
        _ if creator_of(id).is_some() => bail!("no room {id} here (private rooms are invite-only)"),
        _ if id.contains('/') => bail!("room names are CREATOR/NAME with letters, digits, dots, underscores or hyphens"),
        // A plain thread: an open room that needs no create event.
        _ => return Ok((false, None)),
    };
    if let Some(Event::Vouch { .. }) = event {
        ensure!(state.creator.as_deref() == Some(from_n.as_str()), "only the room's creator vouches for its members");
    }
    if !state.private() {
        return Ok((false, None));
    }
    ensure!(state.is_member(from), "you are not a member of {id}");
    if let Some(Event::Remove { members }) = event {
        let creator = state.creator.as_deref() == Some(from_n.as_str());
        ensure!(creator || members.iter().all(|m| norm(m) == from_n), "only the creator removes others; use leave");
    }
    let mut names: Vec<String> = state.members.keys().cloned().collect();
    if let Some(e) = event {
        names.extend(e.added().iter().map(|m| norm(m)));
    }
    names.sort();
    names.dedup();
    ensure!(names.len() <= MAX_ROOM_MEMBERS, "a room has at most {MAX_ROOM_MEMBERS} members");
    Ok((true, Some(names)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev<'a>(id: &'a str, ts: &'a str, from: &'a str, event: &'a Event) -> Folded<'a> {
        Folded { id, ts, from, event }
    }

    #[test]
    fn dm_ids_are_symmetric() {
        assert_eq!(dm_id("dana", "Ops.Bob"), dm_id("ops.bob", "DANA"));
        assert_eq!(dm_id("b", "a"), "dm:a+b");
        assert_eq!(dm_pair("dm:a+b"), Some(("a".into(), "b".into())));
        assert_eq!(dm_pair("dm:b+a"), None);
        assert!(room_to("dana/plan") == "room:dana/plan" && room_to("a b") == "room:");
    }

    #[test]
    fn room_calls() {
        // The six example texts from #31: line start, later line, indented, mid-sentence, beside a real name, capitals.
        assert!(room_call("@room meeting in five"));
        assert!(room_call("first line\n@room look at this"));
        assert!(room_call("  @room indented"));
        assert!(!room_call("no need to @room for this"));
        assert!(room_call("@bob see this\n@room too"));
        assert!(room_call("@ROOM caps"));
        // and its edges
        assert!(!room_call("write at-room, not @room"), "only at the start of a line");
        assert!(room_call("@room."), "a full stop ends the word");
        assert!(!room_call("@roomy"), "a longer name is not a call");
        assert!(!room_call("@ro"), "short text");
        assert!(room_call("x\r\n\t@room tab"), "a tab before it");
        let members: Vec<String> = ["alice", "bob", "carol", "room"].iter().map(|s| s.to_string()).collect();
        let all = expand_room_call(vec!["bob".into(), "room".into()], &members, "Alice");
        assert_eq!(all, vec!["bob", "carol"], "direct names first; the sender and \"room\" are never added");
        let many: Vec<String> = (0..40).map(|i| format!("m{i}")).collect();
        let all = expand_room_call(vec!["x".into()], &many, "alice");
        assert_eq!((all.len(), all[0].as_str()), (MAX_MENTIONS, "x"), "the cap holds, direct names kept");
        let meta = Meta { room: Some("dana/x".into()), mentions: vec!["bob".into(), "carol".into()], ..Default::default() };
        assert_eq!(room_mentions(&meta, "hi @bob\n@room too"), vec!["carol"], "a name written directly is not a room mention");
        assert!(room_mentions(&meta, "hi @bob and @carol, no @room").is_empty(), "names written in the text are direct");
        let raw = Meta { room: Some("dana/x".into()), mentions: vec!["Bob".into(), "carol".into()], ..Default::default() };
        assert_eq!(room_mentions(&raw, "hi @bob"), vec!["carol"], "case-insensitive; listed but not written is not direct");
        let plain = Meta { room: None, ..meta };
        assert!(room_mentions(&plain, "@room x").is_empty(), "outside a room there is no call");
    }

    /// A field a later release adds under `ext` parses here and is kept, so the sender's digest still matches; any
    /// change to it breaks that digest; only lowercase names are keys.
    #[test]
    fn ext_fields_from_a_later_release_parse_and_stay_signed() {
        let raw = r#"{"room":"dana/x","ext":{"kel_sn":7,"wake":{"after":"2027-01-01T00:00:00Z"}}}"#;
        let m = Meta::parse(raw).unwrap();
        assert_eq!((m.room.as_deref(), m.ext["kel_sn"].clone()), (Some("dana/x"), serde_json::json!(7)));
        assert_eq!(serde_json::to_string(&m).unwrap(), raw, "kept as sent");
        Meta::parse(r#"{"ext":{"only":true}}"#).unwrap();
        let salt = [7u8; 16];
        let digest = |meta: &str| crate::envelope::post_digest_meta(&salt, "hi", &[], meta).unwrap();
        assert_ne!(digest(raw), digest(&raw.replace("7", "8")), "the digest covers ext");
        for bad in [r#"{"ext":{"Kel":1}}"#, r#"{"ext":{"":1}}"#, r#"{"ext":{"a-b":1}}"#, r#"{"other":1}"#] {
            assert!(Meta::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn mentions() {
        assert_eq!(mentions_in("hi @Alice and @ops.bob. mail a@b.c @@x @a_1-"), vec!["alice", "ops.bob", "a_1"]);
        assert_eq!(dm_pair(&dm_id("p.bob", "fable")), Some(("fable".into(), "p.bob".into())));
        assert_eq!(creator_of("fable/plan"), Some("fable"));
    }

    #[test]
    fn membership_folds_with_rights_and_leave_wins_ties() {
        let create = Event::Create { private: true, history: History::Full, topic: "t".into(), members: vec!["bob".into()] };
        let add_carol = Event::Add { members: vec!["carol".into()] };
        let leave = Event::Leave {};
        let remove_bob = Event::Remove { members: vec!["bob".into()] };
        let add_eve = Event::Add { members: vec!["eve".into()] };
        let mut events = vec![
            ev("2", "2026-01-01T00:00:02.000Z", "bob", &add_carol),
            ev("1", "2026-01-01T00:00:01.000Z", "dana", &create),
            // carol leaves at the same time someone re-adds her: the leave wins.
            ev("3", "2026-01-01T00:00:03.000Z", "carol", &leave),
            ev("4", "2026-01-01T00:00:03.000Z", "bob", &add_carol),
            // eve is not a member: her add does nothing. bob cannot remove others... but may remove himself.
            ev("5", "2026-01-01T00:00:04.000Z", "eve", &add_eve),
        ];
        let s = fold("dana/plan", &mut events);
        assert_eq!(s.kind, Kind::Private);
        assert_eq!(s.members.keys().collect::<Vec<_>>(), ["bob", "dana"]);
        assert!(s.former.contains("carol"));
        let mut events = vec![ev("1", "2026-01-01T00:00:01.000Z", "dana", &create),
                              ev("2", "2026-01-01T00:00:02.000Z", "dana", &remove_bob)];
        let s = fold("dana/plan", &mut events);
        assert_eq!(s.members.keys().collect::<Vec<_>>(), ["dana"]);
        // A create by someone other than the id's creator is ignored.
        let mut events = vec![ev("1", "2026-01-01T00:00:01.000Z", "eve", &create)];
        assert!(!fold("dana/plan", &mut events).created);
    }

    #[test]
    fn plans_follow_membership() {
        let create = Event::Create { private: true, history: History::Full, topic: String::new(), members: vec!["bob".into()] };
        assert_eq!(plan("dana/x", None, "dana", Some(&create)).unwrap(), (true, Some(vec!["bob".into(), "dana".into()])));
        assert!(plan("dana/x", None, "bob", Some(&create)).is_err());
        assert!(plan("dana/x", None, "dana", None).is_err());
        let mut events = vec![ev("1", "2026-01-01T00:00:01.000Z", "dana", &create)];
        let s = fold("dana/x", &mut events);
        assert!(plan("dana/x", Some(&s), "eve", None).is_err());
        let add = Event::Add { members: vec!["carol".into()] };
        assert_eq!(plan("dana/x", Some(&s), "bob", Some(&add)).unwrap().1.unwrap(), ["bob", "carol", "dana"]);
        assert!(plan("dana/x", Some(&s), "bob", Some(&Event::Remove { members: vec!["dana".into()] })).is_err());
        assert_eq!(plan("general", None, "eve", None).unwrap(), (false, None));
        assert_eq!(plan(&dm_id("a", "b"), None, "a", None).unwrap(), (true, Some(vec!["a".into(), "b".into()])));
        assert!(plan(&dm_id("a", "b"), None, "c", None).is_err());
        // Only the creator vouches, and a vouch changes no membership.
        let vouch = Event::Vouch { members: vec![] };
        assert!(plan("dana/x", Some(&s), "bob", Some(&vouch)).is_err());
        assert_eq!(plan("dana/x", Some(&s), "dana", Some(&vouch)).unwrap().1.unwrap(), ["bob", "dana"]);
        let mut events = vec![ev("1", "2026-01-01T00:00:01.000Z", "dana", &create), ev("2", "2026-01-01T00:00:02.000Z", "dana", &vouch)];
        assert_eq!(fold("dana/x", &mut events).members.keys().collect::<Vec<_>>(), ["bob", "dana"]);
    }

    #[test]
    fn meta_is_bounded() {
        assert!(Meta::parse("").unwrap().is_empty());
        assert!(Meta::parse("{}").is_err());
        assert!(Meta::parse(r#"{"room":"x","extra":1}"#).is_err());
        let m = Meta::parse(r#"{"room":"dana/x","event":{"op":"add","members":["bob"]}}"#).unwrap();
        assert_eq!(m.event, Some(Event::Add { members: vec!["bob".into()] }));
        assert!(Meta::parse(r#"{"event":{"op":"leave"}}"#).is_err());
        assert!(Meta::parse(r#"{"grant":[{"env":"x","ck":"y"}]}"#).is_err());
        let k = crate::keys::fmt_key(&crate::keys::Seed::generate().public());
        let vouch = |name: &str, nodes: &str| format!(r#"{{"room":"dana/x","event":{{"op":"vouch","members":[{{"name":"{name}","sub":"agent:{name}","key":"{k}","nodes":[{nodes}]}}]}}}}"#);
        assert!(Meta::parse(&vouch("bob", &format!("\"{k}\""))).is_ok());
        assert!(Meta::parse(&vouch("bob", "")).is_err(), "a vouched member names at least one node");
        assert!(Meta::parse(&vouch("bob", "\"x\"")).is_err(), "nodes are keys");
        assert!(Meta::parse(&vouch("a b", &format!("\"{k}\""))).is_err());
    }
}
