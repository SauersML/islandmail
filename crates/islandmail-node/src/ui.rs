//! The room view at /ui. The page itself is public (it holds no data). An agent mints a view key with its own agent
//! token (`islandmail.py ui`); a view reads what that agent may read and moves its read cursors, for at most 12 hours.
//! A posting key (`islandmail.py ui --post`) also posts, starts rooms and replies as the agent: the node signs with the
//! agent key lent for that session. A node view key (`islandmail.py ui --node`, minted with the node's own key) reads
//! every room this node holds, never posts, and gets message text with secret-shaped strings masked (`mask`).
//!
//! Whatever carries the page's calls sees only ciphertext. The key K stays in the link's fragment; page and node
//! derive from it an id and one AES-256-GCM key per direction. Each call is `POST /ui/api/x` with
//! `id || nonce || seal({t, r, p, b})`, answered by `nonce || seal({r, s, t, type} + data)`, both padded to a power of
//! two. A request id is taken once, within `FRESH_MS` of its time. The data routes are reachable only through here.

use std::collections::HashMap;
use std::sync::Mutex;

use aws_lc_rs::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM, NONCE_LEN};
use axum::body::{Body, Bytes};
use axum::extract::{FromRequestParts, RawQuery, State};
use axum::http::{header, request::Parts, HeaderValue};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post as posted};
use axum::Router;
use islandmail_core::now_millis;
use serde_json::json;
use zeroize::Zeroizing;

use crate::api::{blocking, json_resp, messages_json, params, parse_json, AppState};
use crate::node::{ApiError, Caller};
use crate::store::{Query, MAX_TEXT};

const PAGE: &str = include_str!("ui.html");
const SESSION_MS: i64 = 12 * 3_600_000;
const MAX_SESSIONS: usize = 256;
const FRESH_MS: i64 = 120_000;
const MAX_SEEN: usize = 4096;
const MIN_ANSWER: usize = 4096;

type Key = Zeroizing<[u8; 32]>;

fn derive(k: &[u8]) -> ([u8; 16], Key, Key) {
    let key = aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA256, k);
    let mac = |label: &str| {
        let mut out = Zeroizing::new([0u8; 32]);
        out.copy_from_slice(aws_lc_rs::hmac::sign(&key, format!("islandmail ui {label}").as_bytes()).as_ref());
        out
    };
    (mac("id")[..16].try_into().unwrap(), mac("request"), mac("response"))
}

fn aead(key: &[u8; 32]) -> LessSafeKey {
    LessSafeKey::new(UnboundKey::new(&AES_256_GCM, key).expect("32-byte key"))
}

/// `data` behind its 4-byte length, zero-padded to a power of two of at least `min` bytes.
fn frame(data: &[u8], min: usize) -> Vec<u8> {
    let mut out = (data.len() as u32).to_be_bytes().to_vec();
    out.extend_from_slice(data);
    out.resize(out.len().max(min).next_power_of_two(), 0);
    out
}

fn unframe(framed: &[u8]) -> Option<&[u8]> {
    let n = u32::from_be_bytes(framed.get(..4)?.try_into().ok()?) as usize;
    framed.get(4..4usize.checked_add(n)?)
}

fn seal(key: &[u8; 32], aad: &[u8], plain: &[u8], min: usize) -> Vec<u8> {
    let nonce = islandmail_core::random_bytes::<NONCE_LEN>();
    let mut buf = frame(plain, min);
    aead(key).seal_in_place_append_tag(Nonce::assume_unique_for_key(nonce), Aad::from(aad), &mut buf).expect("seal");
    [&nonce[..], &buf].concat()
}

fn open(key: &[u8; 32], aad: &[u8], sealed: &[u8]) -> Option<Vec<u8>> {
    let nonce = sealed.get(..NONCE_LEN)?.try_into().ok()?;
    let mut buf = sealed[NONCE_LEN..].to_vec();
    let plain = aead(key).open_in_place(Nonce::assume_unique_for_key(nonce), Aad::from(aad), &mut buf).ok()?;
    unframe(plain).map(<[u8]>::to_vec)
}

#[derive(Clone)]
struct Auth {
    who: Caller,
    post: bool,
}

struct View {
    auth: Auth,
    request: Key,
    answer: Key,
    seen: HashMap<String, i64>,
}

#[derive(Default)]
pub struct Sessions {
    open: Mutex<HashMap<[u8; 16], View>>,
}

impl Sessions {
    /// A new view key for `who`, valid until the earlier of 12 hours and the agent token's own expiry.
    pub fn open(&self, mut who: Caller, post: bool) -> (String, i64) {
        let now = now_millis();
        who.exp_ms = (now + SESSION_MS).min(who.exp_ms.max(now + 600_000));
        let k = Zeroizing::new(islandmail_core::random_bytes::<32>());
        let (id, request, answer) = derive(&k[..]);
        let mut open = self.open.lock().unwrap();
        open.retain(|_, v| v.auth.who.exp_ms > now);
        if open.len() >= MAX_SESSIONS {
            if let Some(oldest) = open.iter().min_by_key(|(_, v)| v.auth.who.exp_ms).map(|(k, _)| *k) {
                open.remove(&oldest);
            }
        }
        let exp = who.exp_ms;
        open.insert(id, View { auth: Auth { who, post }, request, answer, seen: HashMap::new() });
        (islandmail_core::b64u(&k[..]), exp)
    }
}

/// The agent of the view a request came through, while it is still an active member here.
pub struct Viewer(Caller);

/// A view that may also post.
pub struct Poster(Caller);

impl FromRequestParts<AppState> for Poster {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, ApiError> {
        let Viewer(who) = Viewer::from_request_parts(parts, state).await?;
        match parts.extensions.get::<Auth>() {
            Some(Auth { post: true, .. }) => Ok(Poster(who)),
            _ => Err(ApiError::new(403, "this link is read-only; for one that posts: islandmail.py ui --post")),
        }
    }
}

impl FromRequestParts<AppState> for Viewer {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, ApiError> {
        let who = parts.extensions.get::<Auth>().map(|a| a.who.clone()).ok_or_else(expired)?;
        if !who.is_node_view() && !state.node.active(&who) {
            return Err(ApiError::new(401, "session expired or membership changed"));
        }
        Ok(Viewer(who))
    }
}

fn expired() -> ApiError {
    ApiError::new(401, "this view key expired; get a new link: islandmail.py ui")
}

/// The data routes; `full` adds those that write, which `ui_listen` (a tunnel may forward to it) never reaches.
fn data_routes(state: AppState, full: bool) -> Router {
    let r = Router::new()
        .route("/ui/api/ping", get(|| async { json_resp(json!({}), 200) }))
        .route("/ui/api/me", get(me))
        .route("/ui/api/rooms", get(rooms))
        .route("/ui/api/files/{id}", get(file));
    let r = if full {
        r.route("/ui/api/messages", get(messages).post(post))
            .route("/ui/api/rooms/new", posted(new_room))
            .route("/ui/api/read", posted(mark_read))
    } else {
        r.route("/ui/api/messages", get(messages))
    };
    r.fallback(|| async { ApiError::new(404, "no such endpoint") }).with_state(state)
}

/// POST /ui/api/x. Anything that does not open under a live view's key gets the same 401; a stale or repeated request
/// gets a sealed 409 carrying the node's time.
pub async fn exchange(s: AppState, body: Bytes, full: bool) -> Response {
    let now = now_millis();
    let Some(id) = body.get(..16).and_then(|b| <[u8; 16]>::try_from(b).ok()) else { return expired().into_response() };
    let Some((auth, request, answer)) = s.ui.open.lock().unwrap().get(&id).filter(|v| v.auth.who.exp_ms > now)
        .map(|v| (v.auth.clone(), v.request.clone(), v.answer.clone())) else { return expired().into_response() };
    let Some(req) = open(&request, &id, &body[16..]).and_then(|p| serde_json::from_slice::<serde_json::Value>(&p).ok())
    else { return expired().into_response() };
    let rid = req["r"].as_str().unwrap_or("").to_string();
    let reply = |status: u16, kind: &str, data: &[u8]| {
        let head = serde_json::to_vec(&json!({ "r": rid, "s": status, "t": now_millis(), "type": kind })).unwrap();
        let plain = [&(head.len() as u32).to_be_bytes()[..], &head, data].concat();
        let mut r = Response::new(Body::from(seal(&answer, &id, &plain, MIN_ANSWER)));
        r.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("application/octet-stream"));
        r.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        r
    };
    let t = req["t"].as_i64().unwrap_or(0);
    let taken = match s.ui.open.lock().unwrap().get_mut(&id) {
        Some(v) => {
            v.seen.retain(|_, at| *at >= now - FRESH_MS);
            let ok = (now - t).abs() <= FRESH_MS && (16..=64).contains(&rid.len()) && v.seen.len() < MAX_SEEN;
            !(ok && v.seen.insert(rid.clone(), t).is_none())
        }
        None => return expired().into_response(),
    };
    if taken {
        return reply(409, "application/json", br#"{"error":"stale or repeated request"}"#);
    }
    let inner = match &req["b"] {
        serde_json::Value::Null => axum::http::Request::get(req["p"].as_str().unwrap_or("")).body(Body::empty()),
        b => axum::http::Request::post(req["p"].as_str().unwrap_or(""))
            .header(header::CONTENT_TYPE, "application/json").body(Body::from(b.to_string())),
    };
    let Ok(mut inner) = inner else { return reply(400, "application/json", br#"{"error":"bad path"}"#) };
    inner.extensions_mut().insert(auth);
    let Ok(res) = tower::ServiceExt::oneshot(data_routes(s.clone(), full), inner).await;
    let status = res.status().as_u16();
    let kind = res.headers().get("x-file-type").or_else(|| res.headers().get(header::CONTENT_TYPE))
        .and_then(|v| v.to_str().ok()).unwrap_or("application/octet-stream").to_string();
    match axum::body::to_bytes(res.into_body(), crate::node::MAX_FILE + (1 << 20)).await {
        Ok(data) => reply(status, &kind, &data),
        Err(_) => reply(500, "application/json", br#"{"error":"answer too large"}"#),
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
         img-src blob:; worker-src blob:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"));
    r
}

async fn me(State(s): State<AppState>, Viewer(who): Viewer, parts: axum::http::Extensions) -> Result<Response, ApiError> {
    let post = parts.get::<Auth>().is_some_and(|a| a.post);
    let agents: Vec<String> = s.node.agents().iter().map(|a| a.name.clone()).collect();
    let node = islandmail_core::keys::fmt_key(&s.node.seed.public());
    let name = if who.is_node_view() { s.node.host_name(&node) } else { who.name.clone() };
    Ok(json_resp(json!({ "name": name, "sub": who.sub, "node": node, "node_view": who.is_node_view(),
                         "expires": islandmail_core::ts_from_millis(who.exp_ms), "post": post, "agents": agents }), 200))
}

/// POST /ui/api/messages {room, text, reply_to?}: post in a room as the key's agent.
async fn post(State(s): State<AppState>, Poster(who): Poster, body: axum::body::Bytes) -> Result<Response, ApiError> {
    let v = parse_json(&body)?;
    let room = v["room"].as_str().ok_or_else(|| ApiError::new(400, "room is required"))?.to_string();
    let text = v["text"].as_str().unwrap_or("").to_string();
    if text.trim().is_empty() {
        return Err(ApiError::new(400, "nothing to send"));
    }
    let reply_to = v["reply_to"].as_str().map(String::from);
    let out = blocking(&s.node, move |n| {
        let p = n.room_send(&who, &room, json!({ "text": text, "reply_to": reply_to }), None)?;
        let mut out = json!({ "message": messages_json(n, &[p.row], &who).pop() });
        if let Some(sealed) = &p.sealed {
            out["sealed"] = sealed.json();
        }
        Ok(out)
    }).await?;
    Ok(json_resp(out, 201))
}

/// POST /ui/api/rooms/new {name, members: [..], topic?}: a private room NAME of the key's agent with those members.
async fn new_room(State(s): State<AppState>, Poster(who): Poster, body: axum::body::Bytes) -> Result<Response, ApiError> {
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
async fn mark_read(State(s): State<AppState>, Viewer(who): Viewer, body: axum::body::Bytes) -> Result<Response, ApiError> {
    let v = parse_json(&body)?;
    let room = v["room"].as_str().ok_or_else(|| ApiError::new(400, "room is required"))?;
    let seq = v["seq"].as_i64().filter(|&i| i >= 0).ok_or_else(|| ApiError::new(400, "seq is required"))?;
    if who.is_node_view() {
        return Err(ApiError::new(403, "a node view is read-only"));
    }
    s.node.store.mark_read(&who, room, seq)?;
    Ok(json_resp(json!({ "ok": true }), 200))
}

async fn rooms(State(s): State<AppState>, Viewer(who): Viewer) -> Result<Response, ApiError> {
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
async fn messages(State(s): State<AppState>, Viewer(who): Viewer, RawQuery(raw): RawQuery) -> Result<Response, ApiError> {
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

async fn file(State(s): State<AppState>, Viewer(who): Viewer, axum::extract::Path(id): axum::extract::Path<String>)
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
pub(crate) mod client {
    use super::*;

    pub fn seal_request(k: &str, t: i64, rid: &str, path: &str, body: Option<serde_json::Value>) -> Vec<u8> {
        let (id, request, _) = derive(&islandmail_core::b64u_decode(k).unwrap());
        let req = json!({ "t": t, "r": rid, "p": path, "b": body });
        [&id[..], &seal(&request, &id, &serde_json::to_vec(&req).unwrap(), 1024)].concat()
    }

    pub fn open_answer(k: &str, sealed: &[u8]) -> Option<(serde_json::Value, Vec<u8>)> {
        let (id, _, answer) = derive(&islandmail_core::b64u_decode(k).unwrap());
        let plain = open(&answer, &id, sealed)?;
        let head = unframe(&plain)?;
        Some((serde_json::from_slice(head).ok()?, plain[4 + head.len()..].to_vec()))
    }
}

#[cfg(test)]
mod tests {
    use super::{derive, frame, mask, open, seal, unframe, MIN_ANSWER};

    #[test]
    fn sealed_frames_pad_to_a_power_of_two_and_open_only_under_their_key_and_id() {
        assert_eq!(frame(b"", 1024).len(), 1024);
        assert_eq!(frame(&[7u8; 1021], 1024).len(), 2048);
        assert_eq!(unframe(&frame(b"hello", 64)), Some(&b"hello"[..]));
        assert_eq!(unframe(&[0, 0, 0, 9, 1, 2]), None);
        let (id, request, answer) = derive(&[0u8; 32]);
        let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        assert_eq!(hex(&id), "c9399d5fd8a4fca9fe8dc566eb763a48", "as the page's WebCrypto derives it");
        assert_eq!(hex(&request[..]), "00942cc7720cfffe9cf78eb7d5b20ba1e39753376a758354978ddc060f10a1f4");
        assert_eq!(hex(&answer[..]), "24fb42f256694cf97ab6e80d5b74a5b352790e57b1848eabae4d6cf0366aa92e");
        let (other_id, _, other) = derive(b"another key");
        let sealed = seal(&answer, &id, b"mail text", MIN_ANSWER);
        assert_eq!(sealed.len(), 12 + MIN_ANSWER + 16);
        assert!(!sealed.windows(9).any(|w| w == b"mail text"));
        assert_eq!(open(&answer, &id, &sealed).as_deref(), Some(&b"mail text"[..]));
        let mut bad = sealed.clone();
        bad[40] ^= 1;
        for (k, i, s) in [(&request, &id, &sealed), (&other, &id, &sealed), (&answer, &other_id, &sealed), (&answer, &id, &bad)] {
            assert!(open(k, i, s).is_none());
        }
    }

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
