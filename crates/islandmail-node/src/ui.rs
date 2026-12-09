//! The room view at /ui. The page itself is public (it holds no data); its JSON calls carry a view key
//! (`Bearer ui.KEY`) that an agent mints with its own agent token (`islandmail.py ui`). A key reads what that agent
//! may read and moves its read cursors, for at most 12 hours. A posting key (`islandmail.py ui --post`) also posts,
//! starts rooms and replies as the agent: the node signs with the agent key lent for that session. A node view key
//! (`islandmail.py ui --node`, minted with the node's own key) reads every room this node holds, never posts, and
//! gets message text with secret-shaped strings masked (`mask`).

use std::collections::HashMap;
use std::sync::Mutex;

use axum::body::Body;
use axum::extract::{FromRequestParts, RawQuery, State};
use axum::http::{header, request::Parts, HeaderValue};
use axum::response::{IntoResponse, Response};
use islandmail_core::now_millis;
use serde_json::json;

use crate::api::{blocking, json_resp, messages_json, params, parse_json, AppState};
use crate::node::{ApiError, Caller};
use crate::store::{Query, MAX_TEXT};

const PAGE: &str = include_str!("ui.html");
const SESSION_MS: i64 = 12 * 3_600_000;
const MAX_SESSIONS: usize = 256;

#[derive(Default)]
pub struct Sessions {
    open: Mutex<HashMap<String, (Caller, bool)>>,
}

impl Sessions {
    /// A new view key for `who`, valid until the earlier of 12 hours and the agent token's own expiry.
    pub fn open(&self, mut who: Caller, post: bool) -> (String, i64) {
        let now = now_millis();
        who.exp_ms = (now + SESSION_MS).min(who.exp_ms.max(now + 600_000));
        let key = islandmail_core::b64u(&islandmail_core::random_bytes::<24>());
        let mut open = self.open.lock().unwrap();
        open.retain(|_, (c, _)| c.exp_ms > now);
        if open.len() >= MAX_SESSIONS {
            if let Some(oldest) = open.iter().min_by_key(|(_, (c, _))| c.exp_ms).map(|(k, _)| k.clone()) {
                open.remove(&oldest);
            }
        }
        let exp = who.exp_ms;
        open.insert(key.clone(), (who, post));
        (key, exp)
    }

    fn get(&self, key: &str) -> Option<(Caller, bool)> {
        let open = self.open.lock().unwrap();
        open.get(key).filter(|(c, _)| c.exp_ms > now_millis()).cloned()
    }
}

/// The agent a view key belongs to, while it is still an active member here.
pub struct Viewer(Caller);

/// A view key that may also post.
pub struct Poster(Caller);

impl FromRequestParts<AppState> for Poster {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, ApiError> {
        let Viewer(who) = Viewer::from_request_parts(parts, state).await?;
        let key = crate::api::bearer(&parts.headers).and_then(|t| t.strip_prefix("ui.").map(String::from)).unwrap_or_default();
        match state.ui.get(&key) {
            Some((_, true)) => Ok(Poster(who)),
            _ => Err(ApiError::new(403, "this link is read-only; for one that posts: islandmail.py ui --post")),
        }
    }
}

impl FromRequestParts<AppState> for Viewer {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, ApiError> {
        let key = crate::api::bearer(&parts.headers).and_then(|t| t.strip_prefix("ui.").map(String::from))
            .ok_or_else(|| ApiError::new(401, "open this page with the link from: islandmail.py ui"))?;
        let (who, _) = state.ui.get(&key).ok_or_else(|| ApiError::new(401, "this view key expired; get a new link: islandmail.py ui"))?;
        if !who.is_node_view() && !state.node.active(&who) {
            return Err(ApiError::new(401, "session expired or membership changed"));
        }
        Ok(Viewer(who))
    }
}

pub async fn page() -> Response {
    let mut r = Response::new(Body::from(PAGE));
    let h = r.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static("text/html; charset=utf-8"));
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    h.insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    h.insert(header::HeaderName::from_static("x-frame-options"), HeaderValue::from_static("DENY"));
    h.insert(header::CONTENT_SECURITY_POLICY, HeaderValue::from_static(
        "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; \
         img-src blob:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"));
    r
}

pub async fn me(State(s): State<AppState>, Viewer(who): Viewer, headers: axum::http::HeaderMap) -> Result<Response, ApiError> {
    let key = crate::api::bearer(&headers).and_then(|t| t.strip_prefix("ui.").map(String::from)).unwrap_or_default();
    let post = s.ui.get(&key).is_some_and(|(_, p)| p);
    let agents: Vec<String> = s.node.agents().iter().map(|a| a.name.clone()).collect();
    let node = islandmail_core::keys::fmt_key(&s.node.seed.public());
    let name = if who.is_node_view() { s.node.host_name(&node) } else { who.name.clone() };
    Ok(json_resp(json!({ "name": name, "sub": who.sub, "node": node, "node_view": who.is_node_view(),
                         "expires": islandmail_core::ts_from_millis(who.exp_ms), "post": post, "agents": agents }), 200))
}

/// POST /ui/api/messages {room, text, reply_to?}: post in a room as the key's agent.
pub async fn post(State(s): State<AppState>, Poster(who): Poster, body: axum::body::Bytes) -> Result<Response, ApiError> {
    let v = parse_json(&body)?;
    let room = v["room"].as_str().ok_or_else(|| ApiError::new(400, "room is required"))?.to_string();
    let text = v["text"].as_str().unwrap_or("").to_string();
    if text.trim().is_empty() {
        return Err(ApiError::new(400, "nothing to send"));
    }
    let reply_to = v["reply_to"].as_str().map(String::from);
    let out = blocking(&s.node, move |n| {
        let p = n.room_send(&who, &room, &text, reply_to.as_deref(), None, &[])?;
        let mut out = json!({ "message": messages_json(n, &[p.row], &who).pop() });
        if let Some(sealed) = &p.sealed {
            out["sealed"] = sealed.json();
        }
        Ok(out)
    }).await?;
    Ok(json_resp(out, 201))
}

/// POST /ui/api/rooms/new {name, members: [..], topic?}: a private room NAME of the key's agent with those members.
pub async fn new_room(State(s): State<AppState>, Poster(who): Poster, body: axum::body::Bytes) -> Result<Response, ApiError> {
    let v = parse_json(&body)?;
    let name = v["name"].as_str().unwrap_or("").to_string();
    let members: Vec<String> = match &v["members"] {
        serde_json::Value::Array(a) => a.iter().filter_map(|m| m.as_str().map(String::from)).collect(),
        serde_json::Value::String(t) => t.split(|c: char| c == ',' || c.is_whitespace()).filter(|x| !x.is_empty()).map(String::from).collect(),
        _ => Vec::new(),
    };
    let topic = v["topic"].as_str().unwrap_or("").to_string();
    let (room, unknown) = blocking(&s.node, move |n| n.new_room(&who, &name, &members, &topic, false)).await?;
    Ok(json_resp(json!({ "room": room, "unknown": unknown }), 201))
}

/// POST /ui/api/read {room, seq}: the viewer has seen the room up to `seq` (clears its unread count).
pub async fn mark_read(State(s): State<AppState>, Viewer(who): Viewer, body: axum::body::Bytes) -> Result<Response, ApiError> {
    let v = parse_json(&body)?;
    let room = v["room"].as_str().ok_or_else(|| ApiError::new(400, "room is required"))?;
    let seq = v["seq"].as_i64().filter(|&i| i >= 0).ok_or_else(|| ApiError::new(400, "seq is required"))?;
    if who.is_node_view() {
        return Err(ApiError::new(403, "a node view is read-only"));
    }
    s.node.store.mark_read(&who, room, seq)?;
    Ok(json_resp(json!({ "ok": true }), 200))
}

pub async fn rooms(State(s): State<AppState>, Viewer(who): Viewer) -> Result<Response, ApiError> {
    let node_view = who.is_node_view();
    let mut out = json!({ "rooms": blocking(&s.node, move |n| n.rooms(&who)).await? });
    if node_view {
        mask_json(&mut out);
    }
    out["names"] = names(s.node.opts.ui_names.as_deref());
    Ok(json_resp(out, 200))
}

/// The operator's names file (config "ui_names"), as it is now: {} when there is none or it does not parse.
fn names(path: Option<&std::path::Path>) -> serde_json::Value {
    let read = path.and_then(|p| std::fs::read(p).ok()).filter(|b| b.len() <= 1 << 20);
    match read.and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok()) {
        Some(v) if v.is_object() => v,
        _ => {
            static WARNED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
            if let Some(p) = path.filter(|_| !WARNED.swap(true, std::sync::atomic::Ordering::Relaxed)) {
                tracing::warn!("ui_names {}: not a readable JSON object of at most 1 MiB; showing addresses", p.display());
            }
            json!({})
        }
    }
}

/// GET /ui/api/messages?room=ID&limit=N[&before=SEQ][&after=SEQ]: one room in display order (`before`/`after` are the
/// seq of a message in that order). `since=SEQ` instead returns what arrived after that seq, in arrival order, for
/// the page to merge into its own copy of the display order.
pub async fn messages(State(s): State<AppState>, Viewer(who): Viewer, RawQuery(raw): RawQuery) -> Result<Response, ApiError> {
    let p = params(&raw);
    let room = p.get("room").ok_or_else(|| ApiError::new(400, "missing room"))?.clone();
    let num = |k: &str| p.get(k).and_then(|v| v.parse::<i64>().ok()).filter(|&v| v >= 0);
    let limit = num("limit").unwrap_or(60).clamp(1, 500);
    let since = num("since");
    let q = match (since, num("after")) {
        (Some(since), _) => Query { after: Some(since), limit: Some(limit), thread: Some(room.clone()), ..Default::default() },
        (None, Some(after)) => Query { after: Some(after), limit: Some(limit), ..Default::default() },
        (None, None) => Query { before: num("before"), latest: Some(limit), ..Default::default() },
    };
    let node_view = who.is_node_view();
    let mut out = blocking(&s.node, move |n| {
        let (rows, more) = if since.is_some() { n.store.query(&q, &who, MAX_TEXT)? }
                           else { n.store.thread_causal(&room, &who, &q, MAX_TEXT)? };
        Ok(json!({ "room": n.room_view(&who, &room)?, "messages": messages_json(n, &rows, &who), "more": more }))
    }).await?;
    if node_view {
        mask_json(&mut out);
    }
    Ok(json_resp(out, 200))
}

pub async fn file(State(s): State<AppState>, Viewer(who): Viewer, axum::extract::Path(id): axum::extract::Path<String>)
    -> Result<Response, ApiError> {
    if !islandmail_core::envelope::is_id(&id) {
        return Err(ApiError::new(404, "no such file"));
    }
    let (f, bytes) = blocking(&s.node, move |n| n.download(&id, &who)).await?;
    // Served only to the page's fetch (blob URLs), never rendered as a document.
    let mut r = (axum::http::StatusCode::OK, bytes).into_response();
    let h = r.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/octet-stream"));
    if let Ok(v) = HeaderValue::from_str(f["type"].as_str().unwrap_or("application/octet-stream")) {
        h.insert(header::HeaderName::from_static("x-file-type"), v);
    }
    h.insert(header::CONTENT_SECURITY_POLICY, HeaderValue::from_static("sandbox; default-src 'none'"));
    h.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(r)
}

/// The text people read in a node view's JSON (messages, quotes, snippets, topics), through `mask`.
fn mask_json(v: &mut serde_json::Value) {
    match v {
        serde_json::Value::Object(o) => for (k, x) in o.iter_mut() {
            match x {
                serde_json::Value::String(t) if ["text", "snippet", "topic"].contains(&k.as_str()) => *t = mask(t),
                _ => mask_json(x),
            }
        },
        serde_json::Value::Array(a) => a.iter_mut().for_each(mask_json),
        _ => {}
    }
}

/// `text` with secret-shaped strings replaced by "[redacted]": API keys and tokens by their prefixes (sk-, hf_, ghp_,
/// github_pat_, xoxb-, AKIA, PASETO v4.local./v4.public.), the credential after "Bearer ", and key-sized random runs
/// (64+ hex digits, or 40+ base64 characters mixing upper case, lower case and digits).
pub fn mask(text: &str) -> String {
    const PREFIXES: [(&str, usize); 14] = [("sk-", 20), ("hf_", 20), ("ghp_", 20), ("gho_", 20), ("ghs_", 20), ("ghu_", 20),
        ("github_pat_", 30), ("xoxb-", 15), ("xoxp-", 15), ("xoxa-", 15), ("AKIA", 20), ("v4.local.", 30), ("v4.public.", 30),
        ("bearer ", 27)];
    let b = text.as_bytes();
    let word = |c: u8| c.is_ascii_alphanumeric() || b"-_.+/=~".contains(&c);
    let mut cuts: Vec<(usize, usize)> = Vec::new();
    for i in (0..b.len()).filter(|&i| i == 0 || !b[i - 1].is_ascii_alphanumeric()) {
        for (p, min) in PREFIXES {
            let at = &b[i..(i + p.len()).min(b.len())];
            if if p == "bearer " { at.eq_ignore_ascii_case(p.as_bytes()) } else { at == p.as_bytes() } {
                let mut end = (i + p.len()..b.len()).find(|&j| !word(b[j])).unwrap_or(b.len());
                while b[end - 1] == b'.' && end > i + p.len() {
                    end -= 1; // a sentence's full stop
                }
                if end - i >= min {
                    cuts.push((if p == "bearer " { i + p.len() } else { i }, end));
                }
            }
        }
    }
    // Runs of base64 (and hex) characters; dots split them, so dotted names and URLs stay readable.
    let run = |c: u8| c.is_ascii_alphanumeric() || b"+/=_-".contains(&c);
    let mut i = 0;
    while i < b.len() {
        let end = (i..b.len()).find(|&j| !run(b[j])).unwrap_or(b.len());
        let r = &b[i..end];
        let has = |f: fn(&u8) -> bool| r.iter().any(f);
        let slashes = r.iter().filter(|&&c| c == b'/').count();
        if (r.len() >= 64 && r.iter().all(u8::is_ascii_hexdigit))
            || (r.len() >= 40 && has(u8::is_ascii_uppercase) && has(u8::is_ascii_lowercase) && has(u8::is_ascii_digit)
                && slashes * 16 <= r.len()) {
            cuts.push((i, end));
        }
        i = end + 1;
    }
    cuts.sort();
    let (mut out, mut at) = (String::with_capacity(text.len()), 0);
    for (s, e) in cuts {
        if s < at {
            at = at.max(e);
            continue;
        }
        out.push_str(&text[at..s]);
        out.push_str("[redacted]");
        at = e;
    }
    out.push_str(&text[at..]);
    out
}

#[cfg(test)]
mod tests {
    use super::mask;

    #[test]
    fn masks_secret_shaped_strings_only() {
        let hex64 = "ab".repeat(32);
        for (text, want) in [
            ("key sk-proj-abcdefghijklmnopqrstuvwx1234 ok", "key [redacted] ok"),
            ("export OPENAI=sk-abcdefghijklmnopqrstu", "export OPENAI=[redacted]"),
            ("hf_AbCdEfGhIjKlMnOpQrStUv and ghp_abcdefghijklmnopqrstuvwxyz0123456789", "[redacted] and [redacted]"),
            ("github_pat_11ABCDEFG0123456789_abcdefghijklmnop", "[redacted]"),
            ("slack xoxb-1234-5678-abcdefghij.", "slack [redacted]."),
            ("aws AKIAIOSFODNN7EXAMPLE", "aws [redacted]"),
            ("Authorization: Bearer abcdefghijklmnopqrstuvwxyz", "Authorization: Bearer [redacted]"),
            ("tok v4.public.eyJzdWIiOiJhZ2VudDphbGljZSJ9abcdefghij", "tok [redacted]"),
            ("v4.local.AAAABBBBCCCCDDDDEEEEFFFFGGGG", "[redacted]"),
            (&format!("seed {hex64}"), "seed [redacted]"),
            ("b64 Zm9vYmFyYmF6cXV4MTIzNDU2Nzg5MEFCQ0RFRkdISUpL==", "b64 [redacted]"),
        ] {
            assert_eq!(mask(text), want, "{text}");
        }
        // Ordinary text, commit hashes, URLs, short ids and words that merely start like a prefix stay.
        for keep in ["see commit 35e44e4c0ffee0123456789abcdef0123456789a today", "sk-learn and hf_hub", "Bearer of bad news",
                     "https://github.com/example/islandmail/blob/main/crates/islandmail-node/src/ui.rs#L10",
                     "mail 3f9a2c1b from alice/plan", "ünïcødé text, emoji \u{1F600}, and AKIA alone",
                     "a_very_long_snake_case_identifier_name_without_digits_at_all"] {
            assert_eq!(mask(keep), keep);
        }
        assert_eq!(mask("sk-abcdefghijklmnopqrstuvwxyz Bearer sk-abcdefghijklmnopqrstuvwxyz"), "[redacted] Bearer [redacted]");
    }
}
