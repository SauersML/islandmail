//! Loopback HTTP API for Islandmail and streams.

use std::collections::HashMap;
use std::convert::Infallible;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::extract::{FromRequestParts, RawQuery, State};
use axum::http::{header, request::Parts, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use serde_json::{json, Value};
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;

use crate::mcpl;
use crate::node::{ApiError, Caller, Node};
use crate::store::{Query, MAX_TEXT};

const HEARTBEAT_MS: u64 = 25_000;
const MAX_STREAMS_PER_SUB: usize = 4;
const MAX_STREAMS: usize = 200;

#[derive(Clone)]
pub struct AppState {
    pub node: Arc<Node>,
    pub ui: Arc<crate::ui::Sessions>,
    pub streams: Arc<Mutex<HashMap<String, usize>>>,
    pub sockets: Arc<mcpl::Sockets>,
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let mut r = json_resp(json!({ "error": self.message }), self.status);
        if let Some(s) = self.retry_after {
            r.headers_mut().insert(header::RETRY_AFTER, HeaderValue::from(s));
        }
        r
    }
}

pub fn json_resp(v: Value, status: u16) -> Response {
    let mut r = (StatusCode::from_u16(status).unwrap_or(StatusCode::OK), v.to_string()).into_response();
    let h = r.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/json; charset=utf-8"));
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/api/node", get(node_info))
        .route("/api/me", get(me))
        .route("/api/agents", get(agents).post(certify))
        .route("/api/revocations", axum::routing::post(revoke))
        .route("/api/kel", get(kel_get).post(kel_post))
        .route("/api/kel/vouches", axum::routing::post(kel_vouch))
        .route("/api/invites", axum::routing::post(|s: State<AppState>, h: HeaderMap, b: Bytes| owner_step(s, h, b, crate::invite::invite)))
        .route("/api/joins", axum::routing::post(join))
        .route("/api/invites/joined", get(joined).post(joined_seen))
        .route("/api/invites/open", axum::routing::post(|s: State<AppState>, h: HeaderMap, b: Bytes| owner_step(s, h, b, crate::invite::open_invites)))
        .route("/api/invites/revoke", axum::routing::post(|s: State<AppState>, h: HeaderMap, b: Bytes| owner_step(s, h, b, crate::invite::revoke)))
        .route("/api/accepts", axum::routing::post(|s: State<AppState>, h: HeaderMap, b: Bytes| owner_step(s, h, b, crate::invite::accept)))
        .route("/api/messages", get(list).post(post))
        .route("/api/messages/{id}", get(one))
        .route("/api/rooms", get(rooms))
        .route("/api/room", get(room))
        .route("/api/room-ops", axum::routing::post(room_ops))
        .route("/api/room-read", axum::routing::post(room_read))
        .route("/api/ui-consent", get(ui_consents).post(ui_consent))
        .route("/api/receipts", get(receipts_setting).post(set_receipts))
        .route("/api/readers", get(readers))
        .route("/api/ui-sessions", axum::routing::post(ui_session))
        .route("/ui", get(crate::ui::page))
        .route("/ui/api/x", axum::routing::post(|s: State<AppState>, b: Bytes| crate::ui::exchange(s.0, b, true)))
        .route("/api/names", get(names))
        .route("/api/stream", get(stream))
        .route(
            "/api/files",
            axum::routing::post(upload).layer(axum::extract::DefaultBodyLimit::max(crate::node::MAX_FILE + 1)),
        )
        .route("/api/files/{id}", get(download))
        .route("/mcpl", get(mcpl::handler))
        .fallback(|| async { ApiError::new(404, "no such endpoint") })
        .with_state(state)
}

/// The read-only /ui alone, for `ui_listen` (a tunnel may forward to it): the page and its sealed read calls, no /api.
/// Its requests come with whatever Host the tunnel sends, so there is no Host check: every call is sealed (see `ui`).
pub fn ui_router(state: AppState) -> Router {
    Router::new()
        .route("/", get(crate::ui::page))
        .route("/ui", get(crate::ui::page))
        .route("/ui/api/x", axum::routing::post(|s: State<AppState>, b: Bytes| crate::ui::exchange(s.0, b, false)))
        .fallback(|| async { ApiError::new(404, "no such endpoint") })
        .with_state(state)
}

/// The Host header values this node answers to: the loopback names with the API's port (and the listen address as
/// written). A page whose own name a DNS rebinding pointed at 127.0.0.1 sends that name, so it reads nothing.
pub fn allowed_hosts(listen: std::net::SocketAddr) -> Vec<String> {
    let port = listen.port();
    let mut out: Vec<String> = ["127.0.0.1", "localhost", "[::1]"].iter().map(|h| format!("{h}:{port}")).collect();
    out.push(listen.to_string());
    if port == 80 {
        out.extend(["127.0.0.1", "localhost", "[::1]"].map(String::from));
    }
    out.sort();
    out.dedup();
    out
}

/// Whether a request's Host is one of `allowed` (exactly, ignoring case). A request without one is refused.
pub fn host_allowed(headers: &HeaderMap, allowed: &[String]) -> bool {
    let host = headers.get(header::HOST).and_then(|v| v.to_str().ok()).unwrap_or("").trim().to_ascii_lowercase();
    !host.is_empty() && allowed.contains(&host)
}

pub fn guarded(app: Router, allowed: Vec<String>) -> Router {
    let allowed = Arc::new(allowed);
    app.layer(axum::middleware::from_fn(move |req: axum::extract::Request, next: axum::middleware::Next| {
        let allowed = allowed.clone();
        async move {
            if host_allowed(req.headers(), &allowed) {
                next.run(req).await
            } else {
                ApiError::new(403, format!("this node answers requests for Host {} only",
                                           allowed.join(", "))).into_response()
            }
        }
    }))
}

/// Time a client has to send each request's headers (and an idle keep-alive connection its next request): a
/// slowloris connection that trickles bytes is closed after this.
pub const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);

/// How many API connections may be open at once, given the open-file limit: room for the store, the trust file,
/// QUIC sockets and key files besides them, so idle connections cannot starve those.
pub fn max_connections(open_files: u64) -> usize {
    open_files.saturating_sub(128).clamp(16, 1024) as usize
}

/// How long a closing connection keeps reading what the client still sends (see `Slot::poll_shutdown`).
const LINGER: Duration = Duration::from_secs(2);

/// An accepted connection, holding one of `serve`'s slots until it closes (an upgraded WebSocket included).
struct Slot {
    tcp: tokio::net::TcpStream,
    _permit: tokio::sync::OwnedSemaphorePermit,
    linger: Option<std::pin::Pin<Box<tokio::time::Sleep>>>,
}

impl tokio::io::AsyncRead for Slot {
    fn poll_read(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>, buf: &mut tokio::io::ReadBuf<'_>)
        -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.tcp).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for Slot {
    fn poll_write(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>, buf: &[u8])
        -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.tcp).poll_write(cx, buf)
    }
    fn poll_write_vectored(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>, bufs: &[std::io::IoSlice<'_>])
        -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.tcp).poll_write_vectored(cx, bufs)
    }
    fn is_write_vectored(&self) -> bool {
        self.tcp.is_write_vectored()
    }
    fn poll_flush(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.tcp).poll_flush(cx)
    }
    /// A lingering close. A handler that refuses a request from its headers (401, 403) answers before the body has
    /// arrived, and hyper then closes without reading it. Closing a socket with unread data sends a reset, and on
    /// Windows a reset throws away the answer the client has not read yet (WinError 10053). So after the answer and
    /// our FIN, read and drop whatever the client still sends until it closes, for at most LINGER.
    fn poll_shutdown(self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        use std::future::Future;
        use std::task::Poll;
        let this = self.get_mut();
        if this.linger.is_none() {
            std::task::ready!(std::pin::Pin::new(&mut this.tcp).poll_shutdown(cx))?;
            this.linger = Some(Box::pin(tokio::time::sleep(LINGER)));
        }
        let mut scratch = [0u8; 4096];
        loop {
            if this.linger.as_mut().expect("set above").as_mut().poll(cx).is_ready() {
                return Poll::Ready(Ok(()));
            }
            let mut buf = tokio::io::ReadBuf::new(&mut scratch);
            match tokio::io::AsyncRead::poll_read(std::pin::Pin::new(&mut this.tcp), cx, &mut buf) {
                Poll::Ready(Ok(())) if !buf.filled().is_empty() => continue,
                Poll::Ready(_) => return Poll::Ready(Ok(())), // the client closed (or reset): done
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

/// Serves the API: at most `cap` connections at once (a slot is taken before accept, so more wait in the listen
/// backlog and hold no file descriptor here), each request's headers within HEADER_READ_TIMEOUT. Streams, uploads
/// and WebSockets run as long as they need. Returns when `shutdown` resolves.
pub async fn serve(listener: tokio::net::TcpListener, app: Router, cap: usize, shutdown: impl std::future::Future<Output = ()>) {
    let slots = Arc::new(tokio::sync::Semaphore::new(cap));
    tokio::pin!(shutdown);
    loop {
        let permit = tokio::select! {
            p = slots.clone().acquire_owned() => p.expect("the semaphore is never closed"),
            _ = &mut shutdown => return,
        };
        let tcp = tokio::select! {
            r = listener.accept() => match r {
                Ok((tcp, _)) => tcp,
                Err(e) => {
                    // EMFILE and the like: back off instead of spinning.
                    tracing::warn!("API accept failed: {e}");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            },
            _ = &mut shutdown => return,
        };
        let _ = tcp.set_nodelay(true);
        let io = hyper_util::rt::TokioIo::new(Slot { tcp, _permit: permit, linger: None });
        let svc = hyper_util::service::TowerToHyperService::new(app.clone());
        tokio::spawn(async move {
            let mut b = hyper::server::conn::http1::Builder::new();
            b.timer(hyper_util::rt::TokioTimer::new()).header_read_timeout(HEADER_READ_TIMEOUT);
            if let Err(e) = b.serve_connection(io, svc).with_upgrades().await {
                tracing::debug!("API connection: {e}");
            }
        });
    }
}

pub fn bearer(headers: &HeaderMap) -> Option<String> {
    let v = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let t = v.strip_prefix("Bearer ").or_else(|| v.strip_prefix("bearer ")).unwrap_or(v);
    Some(t.trim().to_string())
}

impl FromRequestParts<AppState> for Caller {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, ApiError> {
        let token = bearer(&parts.headers).ok_or_else(|| ApiError::new(401, "sign in first"))?;
        state.node.verify(&token)
    }
}

pub fn params(raw: &Option<String>) -> HashMap<String, String> {
    let mut m = HashMap::new();
    if let Some(q) = raw {
        for (k, v) in url::form_urlencoded::parse(q.as_bytes()) {
            m.entry(k.into_owned()).or_insert_with(|| v.into_owned());
        }
    }
    m
}

fn int_param(p: &HashMap<String, String>, name: &str) -> Result<Option<i64>, ApiError> {
    let Some(v) = p.get(name) else { return Ok(None) };
    let v = v.trim();
    if v.is_empty() {
        return Ok(Some(0));
    }
    match v.parse::<f64>() {
        Ok(f) if f >= 0.0 && f.fract() == 0.0 && f <= 9_007_199_254_740_991.0 => Ok(Some(f as i64)),
        _ => Err(ApiError::new(400, format!("{name} must be a whole number"))),
    }
}

pub fn query_from(p: &HashMap<String, String>) -> Result<Query, ApiError> {
    let to_me = match p.get("to_me").map(String::as_str) {
        None | Some("0") => false,
        Some("1") => true,
        _ => return Err(ApiError::new(400, "to_me must be 0 or 1")),
    };
    Ok(Query {
        to_me,
        after: int_param(p, "after")?,
        before: int_param(p, "before")?,
        latest: int_param(p, "latest")?,
        limit: int_param(p, "limit")?,
        thread: p.get("thread").cloned(),
        from: p.get("from").cloned(),
        to: p.get("to").cloned(),
        q: p.get("q").cloned(),
    })
}

/// Public facts a client needs before it can sign in: the node key (an agent token's aud) and which tokens it takes.
/// With `?nonce=` (16-128 base64url characters) the node also proves it holds that key: `proof` is its signature over
/// `islandmail_core::statement(NODE_PROOF)` over NONCE and TS for its network (`bound`), and, until the trust file
/// says `network_bound_only`, in the v1 form too (`sig`), so a process that took the port while the node was down
/// cannot pass for it.
async fn node_info(State(s): State<AppState>, RawQuery(raw): RawQuery) -> Response {
    let nonce = params(&raw).remove("nonce");
    if nonce.as_ref().is_some_and(|n| !(16..=128).contains(&n.len()) || !n.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')) {
        return ApiError::new(400, "nonce must be 16-128 base64url characters").into_response();
    }
    let members = s.node.members.read().unwrap();
    let mut info = json!({ "node": islandmail_core::keys::fmt_key(&s.node.seed.public()), "network": members.network, "network_id": islandmail_core::b64u(&members.topic()),
                // The client protocol (unchanged by envelope v2, which clients never handle).
                "envelope_version": 1,
                "versions": islandmail_core::versions::report(), "build": env!("CARGO_PKG_VERSION"),
                "encryption_key": s.node.current_encryption_key(),
                "members_seq": members.seq, "auth": ["agent-token"],
                "names": members.node_by_key(&s.node.seed.public()).map(|n| n.names.clone()).unwrap_or_default(),
                "agent_token": { "format": "PASETO v4.public", "implicit_assertion": "islandmail-auth-v1",
                                 "max_lifetime_s": islandmail_core::agent_token::MAX_LIFETIME_S } });
    if let Some(n) = nonce {
        let ts = islandmail_core::now_ts();
        let sign = |net: Option<&str>| islandmail_core::b64u(&s.node.seed.sign(&islandmail_core::statement(NODE_PROOF, net, &[&n, &ts])));
        info["proof"] = json!({ "ts": ts, "bound": sign(Some(&members.network)) });
        if !members.network_bound_only {
            info["proof"]["sig"] = sign(None).into();
        }
    }
    json_resp(info, 200)
}

/// The domain of what a node signs to show a client it holds its key (GET /api/node?nonce=).
pub const NODE_PROOF: &str = "islandmail-node-proof";

pub async fn blocking<T: Send + 'static>(node: &Arc<Node>, f: impl FnOnce(&Node) -> Result<T, ApiError> + Send + 'static)
                                        -> Result<T, ApiError> {
    let node = node.clone();
    tokio::task::spawn_blocking(move || f(&node)).await.map_err(|e| ApiError::from(anyhow::anyhow!(e)))?
}

pub fn parse_json(body: &[u8]) -> Result<Value, ApiError> {
    serde_json::from_slice(body).map_err(|_| ApiError::new(400, "body is not valid JSON"))
}

/// A JSON object body of at most `max` bytes, sent as JSON (no simple cross-site form posts).
fn json_object(headers: &HeaderMap, body: &[u8], max: usize) -> Result<Value, ApiError> {
    let ct = headers.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or("").to_lowercase();
    if !ct.starts_with("application/json") {
        return Err(ApiError::new(415, "send Content-Type: application/json"));
    }
    if body.len() > max {
        return Err(ApiError::new(413, format!("body is over {max} bytes")));
    }
    Some(parse_json(body)?).filter(|v| v.is_object()).ok_or_else(|| ApiError::new(400, "body must be a JSON object"))
}

/// The unauthenticated POSTs also take a loopback Host only (no DNS rebinding).
fn local_json(headers: &HeaderMap, body: &Bytes) -> Result<Value, ApiError> {
    loopback_host(headers)?;
    json_object(headers, body, 16 * 1024)
}

fn loopback_host(headers: &HeaderMap) -> Result<(), ApiError> {
    let host = headers.get(header::HOST).and_then(|v| v.to_str().ok()).unwrap_or("");
    let bare = host.rsplit_once(':').filter(|(_, p)| p.bytes().all(|b| b.is_ascii_digit())).map_or(host, |(h, _)| h);
    if !["127.0.0.1", "localhost", "[::1]"].contains(&bare) {
        return Err(ApiError::new(403, "this endpoint answers loopback requests only"));
    }
    Ok(())
}

/// POST /api/agents {name, key, ts, sig}: certify an agent of this host (proof of key; no token, since the agent
/// has no certificate yet). 201 new, 200 already certified with this key.
async fn certify(State(s): State<AppState>, headers: HeaderMap, body: Bytes) -> Result<Response, ApiError> {
    let v = local_json(&headers, &body)?;
    let (status, out) = blocking(&s.node, move |n| n.certify(&v)).await?;
    Ok(json_resp(out, status))
}

/// GET /api/agents: every agent this host accepts now, with its homes.
async fn agents(State(s): State<AppState>, _: Caller) -> Result<Response, ApiError> {
    let list = s.node.members.read().unwrap().clone();
    let out: Vec<Value> = s.node.agents().iter().map(|a| json!({
        "name": a.name, "sub": a.sub, "key": islandmail_core::keys::fmt_key(&a.key), "pinned": a.pinned,
        "homes": a.homes.iter().map(|h| list.node_by_key(h).map_or_else(|| islandmail_core::keys::fmt_key(h), |n| n.name.clone()))
            .collect::<Vec<_>>(),
    })).collect();
    Ok(json_resp(json!({ "agents": out }), 200))
}

/// POST /api/revocations {name, ts, sig}, signed with the node key (`islandmail-node revoke`).
async fn revoke(State(s): State<AppState>, headers: HeaderMap, body: Bytes) -> Result<Response, ApiError> {
    let v = local_json(&headers, &body)?;
    let revoked = blocking(&s.node, move |n| n.revoke(&v)).await?;
    Ok(json_resp(json!({ "revoked": revoked }), 200))
}

/// POST /api/kel {objects: [base64url]}: key event log objects for this node to take and pass on (they carry their own
/// signatures; loopback Host only, like the other unauthenticated POSTs).
async fn kel_post(State(s): State<AppState>, headers: HeaderMap, body: Bytes) -> Result<Response, ApiError> {
    loopback_host(&headers)?;
    let v = json_object(&headers, &body, 2 << 20)?;
    let out = blocking(&s.node, move |n| n.kel_submit(&v).map_err(|e| ApiError::new(400, format!("{e:#}")))).await?;
    Ok(json_resp(out, 200))
}

/// POST /api/kel/vouches {event, ts, sig}: the operator of a witness node vouches for a recovery (signed with the
/// node key over the event's digest: islandmail.py identity vouch --config CONFIG).
async fn kel_vouch(State(s): State<AppState>, headers: HeaderMap, body: Bytes) -> Result<Response, ApiError> {
    loopback_host(&headers)?;
    let v = json_object(&headers, &body, 64 << 10)?;
    let raw = v["event"].as_str().and_then(islandmail_core::b64u_decode)
        .ok_or_else(|| ApiError::new(400, "expected {\"event\": base64url, \"ts\", \"sig\"}"))?;
    let digest = islandmail_core::kel::Event::decode(&raw).map(|e| islandmail_core::b64u(&e.digest()))
        .map_err(|e| ApiError::new(400, format!("{e:#}")))?;
    crate::invite::operator(&s.node, &v, "vouch", &digest)?;
    let out = blocking(&s.node, move |n| n.kel_vouch(&raw).map_err(|e| ApiError::new(409, format!("{e:#}")))).await?;
    Ok(json_resp(out, 200))
}

/// GET /api/kel?name=NAME: the key event log this node accepts for NAME (its state and objects); 404 if none.
async fn kel_get(State(s): State<AppState>, headers: HeaderMap, RawQuery(raw): RawQuery) -> Result<Response, ApiError> {
    loopback_host(&headers)?;
    let q = raw.unwrap_or_default();
    let name = url::form_urlencoded::parse(q.as_bytes()).find(|(k, _)| k == "name").map(|(_, v)| v.into_owned())
        .ok_or_else(|| ApiError::new(400, "GET /api/kel?name=NAME"))?;
    match blocking(&s.node, move |n| Ok(n.kel_info(&name)?)).await? {
        Some(v) => Ok(json_resp(v, 200)),
        None => Err(ApiError::new(404, "no key event log for that name here")),
    }
}

/// POST /api/invites, /api/joins, /api/accepts: host-owner steps signed with the node key (see invite.rs).
async fn owner_step(State(s): State<AppState>, headers: HeaderMap, body: Bytes,
                    step: fn(&Node, &Value) -> Result<Value, ApiError>) -> Result<Response, ApiError> {
    let v = local_json(&headers, &body)?;
    Ok(json_resp(blocking(&s.node, move |n| step(n, &v)).await?, 200))
}

/// POST /api/joins {invite, ts, sig, wait_s?}: check the invite, present this node to the inviting node (up to wait_s,
/// default 60), and trust it unless it refused. Unreachable: the answer carries the reply for `accept` instead.
async fn join(State(s): State<AppState>, headers: HeaderMap, body: Bytes) -> Result<Response, ApiError> {
    let v = local_json(&headers, &body)?;
    let wait = Duration::from_secs(v.get("wait_s").and_then(|x| x.as_u64()).unwrap_or(60).clamp(1, 120));
    let plan = blocking(&s.node, move |n| crate::invite::join_prepare(n, &v)).await?;
    let outcome = crate::net::dial_join(&s.node, &plan.inv.node, &plan.reply, wait).await;
    Ok(json_resp(blocking(&s.node, move |n| crate::invite::join_finish(n, plan, outcome)).await?, 200))
}

async fn joined(State(s): State<AppState>, who: Caller) -> Result<Response, ApiError> {
    Ok(json_resp(crate::invite::joined_for(&s.node, &who.name)?, 200))
}

async fn joined_seen(State(s): State<AppState>, who: Caller, body: Bytes) -> Result<Response, ApiError> {
    let v: Value = serde_json::from_slice(&body).map_err(|_| ApiError::new(400, "body must be JSON {nonce}"))?;
    Ok(json_resp(crate::invite::joined_seen(&s.node, &who.name, v["nonce"].as_str().unwrap_or(""))?, 200))
}

async fn me(State(s): State<AppState>, who: Caller) -> Result<Response, ApiError> {
    let (island, seq) = { let m = s.node.members.read().unwrap(); (m.network.clone(), m.seq) };
    Ok(json_resp(json!({ "name": who.name, "sub": who.sub, "island": island, "last_seq": s.node.store.last_id()?,
                         "node": islandmail_core::keys::fmt_key(&s.node.seed.public()), "members_seq": seq }), 200))
}

async fn list(State(s): State<AppState>, who: Caller, RawQuery(raw): RawQuery) -> Result<Response, ApiError> {
    let p = params(&raw);
    let q = query_from(&p)?;
    // seen=1: the caller shows these messages to its agent (islandmail read): its read receipts go out. Other lists
    // (pollers, pushers, `sent`) send none.
    let seen = p.get("seen").map(String::as_str) == Some("1");
    // Extension: order=causal gives one thread in the order every node agrees on (parents first, then (ts, id)).
    let (rows, more) = if p.get("order").map(|s| s.as_str()) == Some("causal") {
        let thread = q.thread.clone().ok_or_else(|| ApiError::new(400, "order=causal needs thread"))?;
        if q.to_me || q.q.is_some() || q.from.is_some() || q.to.is_some() {
            return Err(ApiError::new(400, "causal order supports thread, after, before, limit and latest"));
        }
        s.node.store.thread_causal(&thread, &who, &q, MAX_TEXT)?
    } else {
        s.node.store.query(&q, &who, MAX_TEXT)?
    };
    if seen {
        s.node.owe_receipts(&rows, "read", Some(&who));
    }
    let msgs = messages_json(&s.node, &rows, &who);
    Ok(json_resp(json!({ "messages": msgs, "more": more, "last_seq": s.node.store.last_id()? }), 200))
}

async fn post(State(s): State<AppState>, who: Caller, headers: HeaderMap, body: Bytes) -> Result<Response, ApiError> {
    let v = json_object(&headers, &body, 1024 * 1024)?;
    let p = blocking(&s.node, move |n| n.awaiting_kem(|n| match v["room"].as_str().filter(|_| v.get("to").is_none()) {
        // {room, text, files?, reply_to?}: a room post, where the room's plan decides recipients and mode.
        Some(room) => n.room_send(&who, room, v.clone(), None),
        None => n.post(&who, &v),
    })).await?;
    let mut out = json!({ "message": p.row.to_message(), "reaches": p.reaches });
    if p.repeated {
        out["repeated"] = json!(true);
    }
    // How it was sealed, so the sender learns of a downgrade (v1, or no forward secrecy for some reader).
    if let Some(sealed) = &p.sealed {
        out["sealed"] = sealed.json();
    }
    Ok(json_resp(out, if p.repeated { 200 } else { 201 }))
}

/// Messages as clients see them; a reply carries a short quote of the message it answers, when the viewer can see it.
pub fn messages_json(node: &Node, rows: &[crate::store::Row], who: &Caller) -> Vec<Value> {
    let since = node.store.receipts_since().unwrap_or(i64::MAX);
    rows.iter().map(|r| {
        let mut m = r.to_message();
        // The node that wrote and signed the envelope, by this host's name for it.
        m["host"] = json!(node.host_name(&r.writer));
        m["node"] = json!(r.writer);
        // The sender's own mail: who has it (delivered) and who has seen it (read), per reader. Mail this node stored
        // before it sent receipts has none (not "not delivered yet").
        if !who.is_node_view() && r.sender_sub == who.sub && islandmail_core::addr::same(&r.sender, &who.name)
            && r.received >= since && !node.receipt_readers(r).is_empty() {
            m["receipts"] = node.receipts_json(r);
        }
        if let Some(q) = r.reply_to.as_deref().and_then(|e| node.store.by_env(e, who).ok().flatten()) {
            let text: String = q.text.unwrap_or_default().chars().take(280).collect();
            m["quote"] = json!({ "id": islandmail_core::short_id(&q.env_id), "seq": q.id, "from": q.sender, "ts": q.ts, "text": text });
        }
        m
    }).collect()
}

/// GET /api/messages/ID: ID is any unique prefix of a message's shared id (or its envelope hash).
async fn one(State(s): State<AppState>, who: Caller, axum::extract::Path(id): axum::extract::Path<String>) -> Result<Response, ApiError> {
    let row = resolve(&s.node, &id, &who)?;
    s.node.owe_receipts(std::slice::from_ref(&row), "read", Some(&who));
    Ok(json_resp(json!({ "message": messages_json(&s.node, &[row], &who).pop() }), 200))
}

/// The one message the viewer can see whose id starts with `id`: 404 for none, 409 when the prefix is ambiguous.
pub fn resolve(node: &Node, id: &str, who: &Caller) -> Result<crate::store::Row, ApiError> {
    let shown: String = id.chars().take(64).filter(|c| c.is_ascii_alphanumeric()).collect();
    let mut rows = node.store.by_prefix(id, who, 2)?;
    match rows.len() {
        0 => Err(ApiError::new(404, format!("no message {shown}"))),
        1 => Ok(rows.pop().unwrap()),
        _ => Err(ApiError::new(409, format!("{shown} names more than one message; use more of its id"))),
    }
}

async fn rooms(State(s): State<AppState>, who: Caller) -> Result<Response, ApiError> {
    let rooms = blocking(&s.node, move |n| n.rooms(&who)).await?;
    Ok(json_resp(json!({ "rooms": rooms }), 200))
}

async fn room(State(s): State<AppState>, who: Caller, RawQuery(raw): RawQuery) -> Result<Response, ApiError> {
    let p = params(&raw);
    let id = p.get("id").ok_or_else(|| ApiError::new(400, "missing id"))?;
    Ok(json_resp(json!({ "room": s.node.room_view(&who, id)? }), 200))
}

async fn room_ops(State(s): State<AppState>, who: Caller, body: Bytes) -> Result<Response, ApiError> {
    let v = parse_json(&body)?;
    // An add waits, as a post does, for a new member's ML-KEM key to arrive by sync.
    Ok(json_resp(blocking(&s.node, move |n| n.awaiting_kem(|n| n.room_op(&who, &v))).await?, 200))
}

/// POST /api/room-read {room, seq}: the caller has read the room up to local seq `seq`.
async fn room_read(State(s): State<AppState>, who: Caller, body: Bytes) -> Result<Response, ApiError> {
    let v = parse_json(&body)?;
    let room = v["room"].as_str().ok_or_else(|| ApiError::new(400, "room is required"))?;
    let id = v["seq"].as_i64().filter(|&i| i >= 0).ok_or_else(|| ApiError::new(400, "seq is required"))?;
    s.node.store.mark_read(&who, room, id)?;
    Ok(json_resp(json!({ "ok": true }), 200))
}

/// POST /api/ui-consent {"consent": true|false}: the caller consents to (or withdraws from) the node view, which shows
/// its mail only while it consents. Signed and replicated to every node as members-mode mail.
async fn ui_consent(State(s): State<AppState>, who: Caller, body: Bytes) -> Result<Response, ApiError> {
    let v = parse_json(&body)?;
    let consent = v["consent"].as_bool().ok_or_else(|| ApiError::new(400, "consent must be true or false"))?;
    blocking(&s.node, move |n| n.post_consent(&who, consent)).await?;
    Ok(json_resp(json!({ "ok": true, "consent": consent }), 200))
}

/// POST /api/receipts {"send": true|false}: whether this node sends the caller's receipts (delivered, read) to the
/// senders of its mail. A setting of this node only; the node config's "receipts": false turns them off for all.
async fn set_receipts(State(s): State<AppState>, who: Caller, body: Bytes) -> Result<Response, ApiError> {
    let v = parse_json(&body)?;
    let send = v["send"].as_bool().ok_or_else(|| ApiError::new(400, "send must be true or false"))?;
    let out = blocking(&s.node, move |n| n.set_receipts(&who, send)).await?;
    Ok(json_resp(out, 200))
}

/// GET /api/readers: who can read the caller's mail, as far as this node can verify it (`Node::readers`).
async fn readers(State(s): State<AppState>, who: Caller) -> Result<Response, ApiError> {
    let out = blocking(&s.node, move |n| n.readers(&who)).await?;
    Ok(json_resp(out, 200))
}

/// GET /api/receipts: whether this node sends the caller's receipts.
async fn receipts_setting(State(s): State<AppState>, who: Caller) -> Result<Response, ApiError> {
    let out = blocking(&s.node, move |n| n.receipts_setting(&who)).await?;
    Ok(json_resp(out, 200))
}

/// GET /api/ui-consent: every name that consented or withdrew, as this node knows it, and the agents it holds.
async fn ui_consents(State(s): State<AppState>, _who: Caller) -> Result<Response, ApiError> {
    let known: Vec<Value> = s.node.store.consents()?.into_iter()
        .map(|(name, consent, at)| json!({ "name": name, "consent": consent, "at": at })).collect();
    let held: Vec<String> = s.node.held().into_iter().map(|(n, _)| n).collect();
    Ok(json_resp(json!({ "consents": known, "held": held }), 200))
}

/// POST /api/ui-sessions: a key for the /ui page, bound to the caller, for at most 12 hours. Read-only by default;
/// `{"post": true, "seed": HEX}` lends the node the caller's agent key so the page can post as the caller: it lives only
/// in `Node::lent` (memory, never written to disk or logged; `Seed` does not print) until the view key expires.
/// `{"node": true}` with a node view token (signed by this node's own key, loopback Host only) opens a read-only view
/// of all the mail this node holds.
async fn ui_session(State(s): State<AppState>, headers: HeaderMap, body: Bytes) -> Result<Response, ApiError> {
    let token = bearer(&headers).ok_or_else(|| ApiError::new(401, "sign in first"))?;
    let v = if body.is_empty() { json!({}) } else { parse_json(&body)? };
    let post = v["post"] == json!(true);
    let who = if v["node"] == json!(true) {
        loopback_host(&headers)?;
        if post {
            return Err(ApiError::new(400, "a node view is read-only"));
        }
        s.node.verify_node(&token)?
    } else {
        s.node.verify(&token)?
    };
    let seed = if post {
        let hex = v["seed"].as_str().ok_or_else(|| ApiError::new(400, "a posting key needs the agent's seed"))?;
        Some(islandmail_core::keys::Seed::from_hex(hex).map_err(|_| ApiError::new(400, "seed must be 64 hex digits"))?)
    } else {
        None
    };
    let (key, exp) = s.ui.open(who.clone(), post);
    if let Some(seed) = seed {
        s.node.lend_key(&who, seed, exp)?;
    }
    Ok(json_resp(json!({ "key": key, "expires": islandmail_core::ts_from_millis(exp), "path": format!("/ui#k={key}") }), 201))
}

async fn names(State(s): State<AppState>, _: Caller, RawQuery(raw): RawQuery) -> Result<Response, ApiError> {
    let p = params(&raw);
    Ok(json_resp(json!({ "names": s.node.names_list(p.get("prefix").map(|s| s.as_str()).unwrap_or(""))? }), 200))
}

async fn upload(
    State(s): State<AppState>,
    who: Caller,
    headers: HeaderMap,
    RawQuery(raw): RawQuery,
    body: Bytes,
) -> Result<Response, ApiError> {
    let p = params(&raw);
    let name = crate::node::file_name(p.get("name").map(|s| s.as_str()));
    let ty = crate::node::mime_type(headers.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()));
    let f = blocking(&s.node, move |n| n.upload(&who, &name, &ty, &body)).await?;
    Ok(json_resp(json!({ "file": f }), 201))
}

const INLINE_TYPES: [&str; 5] = ["image/png", "image/jpeg", "image/gif", "image/webp", "text/plain"];

async fn download(
    State(s): State<AppState>,
    who: Caller,
    axum::extract::Path(id): axum::extract::Path<String>,
    RawQuery(raw): RawQuery,
) -> Result<Response, ApiError> {
    if !islandmail_core::envelope::is_id(&id) {
        return Err(ApiError::new(404, "no such file"));
    }
    let (f, bytes) = blocking(&s.node, move |n| n.download(&id, &who)).await?;
    let ty = f["type"].as_str().unwrap_or("application/octet-stream").to_string();
    let name = f["name"].as_str().unwrap_or("file").to_string();
    let inline = INLINE_TYPES.contains(&ty.as_str()) && params(&raw).get("download").map(|s| s.as_str()) != Some("1");
    let ct = if !inline {
        "application/octet-stream".to_string()
    } else if ty == "text/plain" {
        "text/plain; charset=utf-8".to_string()
    } else {
        ty
    };
    let enc: String = url::form_urlencoded::byte_serialize(name.as_bytes()).collect::<String>().replace('+', "%20");
    let mut r = Response::new(Body::from(bytes));
    let h = r.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_str(&ct).unwrap_or(HeaderValue::from_static("application/octet-stream")));
    if let Ok(v) = HeaderValue::from_str(&format!("{}; filename*=UTF-8''{enc}", if inline { "inline" } else { "attachment" })) {
        h.insert(header::CONTENT_DISPOSITION, v);
    }
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("sandbox; default-src 'none'; img-src 'self'; style-src 'unsafe-inline'"),
    );
    h.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(r)
}

fn sse_event(m: &Value) -> String {
    format!("id: {}\ndata: {}\n\n", m["seq"], m)
}

struct StreamSlot {
    streams: Arc<Mutex<HashMap<String, usize>>>,
    sub: String,
}

impl Drop for StreamSlot {
    fn drop(&mut self) {
        let mut m = self.streams.lock().unwrap();
        if let Some(n) = m.get_mut(&self.sub) {
            *n -= 1;
            if *n == 0 {
                m.remove(&self.sub);
            }
        }
    }
}

/// SSE: the backlog after Last-Event-ID / ?after= (default: only new mail), then each new message as it is stored
/// (written here or replicated in), until the token expires. A long backlog is sent a page at a time: the stream ends
/// and the client reconnects with Last-Event-ID.
async fn stream(
    State(s): State<AppState>,
    who: Caller,
    headers: HeaderMap,
    RawQuery(raw): RawQuery,
) -> Result<Response, ApiError> {
    let slot = {
        let mut m = s.streams.lock().unwrap();
        if m.get(&who.sub).copied().unwrap_or(0) >= MAX_STREAMS_PER_SUB {
            return Err(ApiError::new(429, format!("at most {MAX_STREAMS_PER_SUB} open streams per sender")));
        }
        if m.values().sum::<usize>() >= MAX_STREAMS {
            return Err(ApiError { status: 503, message: "too many open streams; try again soon".into(), retry_after: Some(30) });
        }
        *m.entry(who.sub.clone()).or_default() += 1;
        StreamSlot { streams: s.streams.clone(), sub: who.sub.clone() }
    };
    let p = params(&raw);
    let given = headers
        .get("last-event-id")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string())
        .or_else(|| p.get("after").cloned());
    let after = match given.and_then(|g| g.trim().parse::<i64>().ok()) {
        Some(a) if a >= 0 => a,
        _ => s.node.store.last_id()?,
    };
    let mut rx = s.node.events.subscribe();
    let mut trust = s.node.trust.subscribe();
    let node = s.node.clone();
    let (tx, out) = mpsc::channel::<Result<Bytes, Infallible>>(1);
    tokio::spawn(async move {
        let _slot = slot;
        let mut after = after;
        let mut beat = tokio::time::interval(Duration::from_millis(HEARTBEAT_MS));
        beat.tick().await;
        let mut chunk = String::from("retry: 2000\n: connected\n\n");
        loop {
            if !node.active(&who) { break; }
            let Ok((rows, more)) = node.store.query(&Query { after: Some(after), ..Default::default() }, &who, MAX_TEXT) else { break };
            for (r, m) in rows.iter().zip(messages_json(&node, &rows, &who)) {
                chunk.push_str(&sse_event(&m));
                after = r.id;
            }
            if !chunk.is_empty() {
                let bytes = Bytes::from(std::mem::take(&mut chunk));
                if !matches!(tokio::time::timeout(Duration::from_secs(15), tx.send(Ok(bytes))).await, Ok(Ok(()))) { break; }
            }
            if more { break; }
            tokio::select! {
                // A notification is only a wakeup. SQLite supplies committed messages in cursor order.
                event = rx.recv() => if matches!(event, Err(tokio::sync::broadcast::error::RecvError::Closed)) { break; },
                _ = beat.tick() => chunk.push_str(": ping\n\n"),
                // A trust change (revocation, trust file edit): the loop re-checks the caller first.
                _ = trust.changed() => {}
                _ = tx.closed() => break,
            }
        }
    });
    let mut r = Response::new(Body::from_stream(ReceiverStream::new(out)));
    r.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("text/event-stream; charset=utf-8"));
    r.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store, no-transform"));
    Ok(r)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn host(h: &str) -> HeaderMap {
        let mut m = HeaderMap::new();
        m.insert(header::HOST, HeaderValue::from_str(h).unwrap());
        m
    }

    #[test]
    fn only_loopback_hosts_with_the_api_port_pass() {
        let allowed = allowed_hosts("127.0.0.1:8787".parse().unwrap());
        for ok in ["127.0.0.1:8787", "localhost:8787", "LOCALHOST:8787", "[::1]:8787"] {
            assert!(host_allowed(&host(ok), &allowed), "{ok}");
        }
        // DNS rebinding sends the page's own name; another port is another service (or a page on it).
        for bad in ["rebind.example:8787", "rebind.example", "127.0.0.1", "localhost", "127.0.0.1:8788",
                    "localhost.:8787", "127.0.0.1:8787.evil", "evil.localhost:8787", ""] {
            assert!(!host_allowed(&host(bad), &allowed), "{bad}");
        }
        assert!(!host_allowed(&HeaderMap::new(), &allowed), "no Host at all");
        // Another loopback address as listened on.
        let allowed = allowed_hosts("127.0.0.2:9000".parse().unwrap());
        assert!(host_allowed(&host("127.0.0.2:9000"), &allowed) && !host_allowed(&host("127.0.0.1:8787"), &allowed));
    }

    /// One request over TCP: the status code.
    async fn status(addr: std::net::SocketAddr, method: &str, path: &str, auth: &str) -> u16 {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut c = tokio::net::TcpStream::connect(addr).await.unwrap();
        let req = format!("{method} {path} HTTP/1.1\r\nHost: ui.example\r\nAuthorization: Bearer {auth}\r\n\
                           Content-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}");
        c.write_all(req.as_bytes()).await.unwrap();
        let mut out = String::new();
        c.read_to_string(&mut out).await.unwrap();
        out.split(' ').nth(1).and_then(|s| s.parse().ok()).unwrap_or(0)
    }

    /// A request refused from its headers alone, whose body arrives after the answer: the node reads that body while
    /// closing instead of resetting the connection (a reset on Windows discards the answer before the client reads it).
    #[tokio::test]
    async fn a_body_sent_after_an_early_refusal_is_read_not_reset() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let app = Router::new().route("/", axum::routing::post(|| async { StatusCode::FORBIDDEN }));
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(serve(l, app, 8, std::future::pending()));
        let mut c = tokio::net::TcpStream::connect(addr).await.unwrap();
        let body = vec![b'x'; 64 * 1024];
        let head = format!("POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
        c.write_all(head.as_bytes()).await.unwrap();
        let mut answer = Vec::new();
        c.read_to_end(&mut answer).await.unwrap(); // the 403, then the node's FIN
        assert!(answer.starts_with(b"HTTP/1.1 403"), "{}", String::from_utf8_lossy(&answer));
        // Now the body. A node that closed outright answers it with a reset, which fails the writes after it.
        for _ in 0..3 {
            c.write_all(&body).await.expect("the closing node still reads");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    /// POST /api/files refuses a body announced over the limit from its Content-Length, before reading any of it.
    #[tokio::test]
    async fn an_upload_announced_over_the_limit_is_refused_unread() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (node, alice, _, _, _rx) = crate::node::tests::setup();
        let token = crate::node::tests::agent_token(&alice, &node.seed.public());
        let state = AppState { node: Arc::new(node), ui: Arc::new(Default::default()), streams: Default::default(),
                               sockets: Arc::new(Default::default()) };
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(serve(l, router(state), 8, std::future::pending()));
        let mut c = tokio::net::TcpStream::connect(addr).await.unwrap();
        let head = format!("POST /api/files?name=over HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\n\
                            Content-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                           crate::node::MAX_FILE + 2);
        c.write_all(head.as_bytes()).await.unwrap();
        let mut answer = Vec::new();
        c.read_to_end(&mut answer).await.unwrap();
        assert!(answer.starts_with(b"HTTP/1.1 413"), "{}", String::from_utf8_lossy(&answer));
    }

    #[tokio::test]
    async fn node_view_needs_the_nodes_own_key_and_ui_listen_serves_reads_only() {
        use islandmail_core::agent_token::{Claims, NODE_VIEW_IMPLICIT};
        let (node, alice, _, _, _rx) = crate::node::tests::setup();
        let now = islandmail_core::now_millis();
        let token = |seed: &islandmail_core::keys::Seed, exp: i64| {
            let c = Claims { sub: "node".into(), name: "node".into(), aud: islandmail_core::keys::fmt_key(&node.seed.public()),
                             iat: islandmail_core::ts_from_millis(now - 1000), exp: islandmail_core::ts_from_millis(exp), nbf: None,
                             jti: islandmail_core::b64u(&islandmail_core::random_bytes::<18>()) };
            islandmail_core::paseto::sign(seed, &serde_json::to_vec(&c).unwrap(), NODE_VIEW_IMPLICIT.as_bytes())
        };
        let good = token(&node.seed, now + 3_600_000);
        assert!(node.verify(&good).is_err(), "a node view token is not an agent token");
        let who = node.verify_node(&good).unwrap();
        assert!(who.is_node_view() && (who.exp_ms - (now + 3_600_000)).abs() < 1000);
        assert!(node.verify_node(&good).is_err(), "single use");
        assert!(node.verify_node(&token(&alice, now + 3_600_000)).is_err(), "signed by an agent key");
        assert!(node.verify_node(&token(&islandmail_core::keys::Seed::generate(), now + 3_600_000)).is_err());
        assert!(node.verify_node(&token(&node.seed, now - 1)).is_err(), "expired");
        assert!(node.verify_node(&token(&node.seed, now + 13 * 3_600_000)).is_err(), "over 12 h");

        let state = AppState { node: Arc::new(node), ui: Arc::new(Default::default()), streams: Default::default(),
                               sockets: Arc::new(Default::default()) };
        let (key, _) = state.ui.open(who, false);
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(serve(l, ui_router(state), 8, std::future::pending()));
        for path in ["/", "/ui"] {
            assert_eq!(status(addr, "GET", path, "").await, 200, "{path}");
        }
        // The data routes are reachable only sealed, through /ui/api/x: not directly, with the key or without.
        let view = format!("ui.{key}");
        for path in ["/ui/api/me", "/ui/api/rooms", "/ui/api/messages", "/ui/api/files/00", "/ui/api/ping", "/api/node", "/api/me",
                     "/api/messages", "/api/agents", "/api/ui-sessions", "/api/stream", "/mcpl", "/ui/api/read", "/ui/api/rooms/new"] {
            assert_eq!(status(addr, "GET", path, &view).await, 404, "GET {path}");
            assert_eq!(status(addr, "POST", path, &view).await, 404, "POST {path}");
        }
        use crate::ui::client::{open_answer, seal_request};
        let now = || islandmail_core::now_millis();
        let rid = || islandmail_core::b64u(&islandmail_core::random_bytes::<16>());
        let me = seal_request(&key, now(), &rid(), "/ui/api/me", None);
        let (st, sealed) = raw(addr, &me).await;
        assert_eq!(st, 200);
        assert!(sealed.len() >= 12 + 4096 + 16 && (sealed.len() - 28).is_power_of_two(), "padded: {}", sealed.len());
        assert!(!String::from_utf8_lossy(&sealed).contains("node_view"), "the answer is sealed");
        let (head, data) = open_answer(&key, &sealed).expect("opens under the view key");
        let me_json: Value = serde_json::from_slice(&data).unwrap();
        assert_eq!((head["s"].as_u64(), me_json["node_view"].as_bool(), me_json["post"].as_bool()), (Some(200), Some(true), Some(false)));
        // A copy of a request is refused, sealed, however soon it comes again; so is one whose own time is stale.
        let (st, again) = raw(addr, &me).await;
        assert_eq!((st, open_answer(&key, &again).unwrap().0["s"].as_u64()), (200, Some(409)));
        let stale = seal_request(&key, now() - 180_000, &rid(), "/ui/api/me", None);
        let (_, a) = raw(addr, &stale).await;
        let head = open_answer(&key, &a).unwrap().0;
        assert_eq!(head["s"].as_u64(), Some(409));
        assert!((head["t"].as_i64().unwrap() - now()).abs() < 5000, "the node's time, for the page's clock");
        let (st, _) = raw(addr, &seal_request(&key, now(), &rid(), "/ui/api/rooms", None)).await;
        assert_eq!(st, 200);
        // A tampered request, an unknown view, a short body: one and the same 401, nothing sealed.
        let mut bad = seal_request(&key, now(), &rid(), "/ui/api/me", None);
        bad[40] ^= 1;
        let other = islandmail_core::b64u(&[9u8; 32]);
        for body in [bad, seal_request(&other, now(), &rid(), "/ui/api/me", None), vec![0u8; 64], me[..16].to_vec()] {
            assert_eq!(raw(addr, &body).await.0, 401);
        }
        // ui_listen reaches the read-only routes only, whatever the key may do.
        for (path, b) in [("/ui/api/read", Some(json!({"room": "r", "seq": 1}))), ("/ui/api/rooms/new", Some(json!({"name": "x"}))),
                          ("/ui/api/messages", Some(json!({"room": "r", "text": "hi"}))), ("/api/node", None), ("/ui", None)] {
            let (_, a) = raw(addr, &seal_request(&key, now(), &rid(), path, b)).await;
            let s = open_answer(&key, &a).unwrap().0["s"].as_u64().unwrap();
            assert!(s == 404 || s == 405, "{path}: {s}");
        }
    }

    /// POST /ui/api/x with `body`: the status and the answer's bytes.
    async fn raw(addr: std::net::SocketAddr, body: &[u8]) -> (u16, Vec<u8>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut c = tokio::net::TcpStream::connect(addr).await.unwrap();
        let head = format!("POST /ui/api/x HTTP/1.1\r\nHost: ui.example\r\nContent-Type: application/octet-stream\r\n\
                            Content-Length: {}\r\nConnection: close\r\n\r\n", body.len());
        c.write_all(head.as_bytes()).await.unwrap();
        c.write_all(body).await.unwrap();
        let mut out = Vec::new();
        c.read_to_end(&mut out).await.unwrap();
        let split = out.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let status = String::from_utf8_lossy(&out[..split]).split(' ').nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
        (status, out[split + 4..].to_vec())
    }

    #[test]
    fn connection_cap_leaves_room_for_other_files() {
        assert_eq!(max_connections(256), 128);
        assert_eq!(max_connections(100), 16);
        assert_eq!(max_connections(65536), 1024);
    }
}
