//! Each host runs a direct peer and exposes a loopback API to its agents.

use std::path::Path;
use std::sync::{Arc, Mutex};

use anyhow::{bail, Context, Result};
use islandmail_core::keys::fmt_key;
use islandmail_node::{api, config, invite, net, node, private_fs, store};

const IDENTITIES_POLL: std::time::Duration = std::time::Duration::from_secs(2);

const USAGE: &str = "usage:\n  islandmail-node run CONFIG.json\n  islandmail-node keygen SEED_FILE\n  islandmail-node pubkey SEED_FILE\n  \
     islandmail-node network-id\n  islandmail-node agent-token IDENTITY_FILE NODE_KEY [TTL_SECS]\n  islandmail-node revoke CONFIG.json NAME\n  islandmail-node invite-info INVITE\n  \
     islandmail-node query CONFIG.json SQL\n  islandmail-node kel < REQUEST.json   (key event logs: see kel::command)\n  \
     islandmail-node --version";

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let out = match args.first().map(|s| s.as_str()) {
        Some("run") if args.len() == 2 => return run(Path::new(&args[1])).await,
        Some("keygen") if args.len() == 2 => {
            let s = islandmail_core::keys::Seed::generate();
            config::write_seed(Path::new(&args[1]), &s)?;
            fmt_key(&s.public())
        }
        Some("pubkey") if args.len() == 2 => fmt_key(&config::read_seed(Path::new(&args[1]))?.public()),
        Some("network-id") if args.len() == 1 => islandmail_core::b64u(&islandmail_core::random_bytes::<32>()),
        Some("agent-token") if (3..=5).contains(&args.len()) => {
            // An islandmail.py identity file ({name, sub, seed}); refused if other users could read it.
            let path = Path::new(&args[1]);
            let v: serde_json::Value = serde_json::from_str(&config::read_private(path)?).context("identity file is not JSON")?;
            let (Some(name), Some(sub), Some(seed)) = (v["name"].as_str(), v["sub"].as_str(), v["seed"].as_str()) else {
                bail!("identity file needs name, sub and seed");
            };
            let seed = islandmail_core::keys::Seed::from_hex(seed)?;
            let node = islandmail_core::keys::parse_key(&args[2]).context("NODE_KEY (GET /api/node gives it)")?;
            let ttl: i64 = match args.get(3) {
                Some(t) => t.parse().context("TTL_SECS")?,
                None => islandmail_core::agent_token::DEFAULT_LIFETIME_S,
            };
            if !(1..=islandmail_core::agent_token::MAX_LIFETIME_S).contains(&ttl) {
                bail!("TTL_SECS must be 1 to {}", islandmail_core::agent_token::MAX_LIFETIME_S);
            }
            islandmail_core::agent_token::mint(&seed, args.get(4).map(String::as_str), name, sub, &node, islandmail_core::now_millis(), ttl)
        }
        Some("kel") if args.len() == 1 => {
            // Seeds come on stdin (never in arguments, which other local users can read).
            let mut input = String::new();
            std::io::Read::read_to_string(&mut std::io::stdin(), &mut input)?;
            islandmail_node::kel::command(&input)?.to_string()
        }
        Some("invite-info") if args.len() == 2 => invite::info(&args[1]).map_err(anyhow::Error::msg)?.to_string(),
        Some("revoke") if args.len() == 3 => return revoke(Path::new(&args[1]), &args[2]),
        Some("query") if args.len() == 3 => {
            // Read-only SQL over this node's store, which is encrypted at rest: one JSON array per row.
            let cfg = config::Config::load(Path::new(&args[1]))?;
            store::query(&cfg.data_dir.join("mail.sqlite"), &args[2])?.iter()
                .map(|r| serde_json::Value::from(r.clone()).to_string()).collect::<Vec<_>>().join("\n")
        }
        Some("--version" | "-V" | "version") => format!("islandmail-node {}", env!("CARGO_PKG_VERSION")),
        Some("--help" | "-h" | "help") => format!("islandmail-node {}: Islandmail node (see README.md)\n{USAGE}", env!("CARGO_PKG_VERSION")),
        _ => {
            eprintln!("{USAGE}");
            std::process::exit(2)
        }
    };
    println!("{out}");
    Ok(())
}

/// Asks the running node (whose key file this host owner can read) to revoke its certificates for `name`.
fn revoke(path: &Path, name: &str) -> Result<()> {
    use std::io::{Read, Write};
    let cfg = config::Config::load(path)?;
    let seed = config::read_seed(&cfg.node_key_file)?;
    let ts = islandmail_core::now_ts();
    let st = islandmail_core::statement(node::REVOKE_REQUEST, Some(&cfg.members()?.network), &[name, &fmt_key(&seed.public()), &ts]);
    let body = serde_json::json!({ "name": name, "ts": ts, "sig": islandmail_core::b64u(&seed.sign(&st)) }).to_string();
    let addr = cfg.api_listen.replace("localhost:", "127.0.0.1:");
    let mut conn = std::net::TcpStream::connect(&addr).with_context(|| format!("connecting to the node at {addr} (is it running?)"))?;
    write!(conn, "POST /api/revocations HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\n\
                  Content-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len())?;
    let mut resp = String::new();
    conn.read_to_string(&mut resp)?;
    let (head, json) = resp.split_once("\r\n\r\n").unwrap_or((&resp, ""));
    anyhow::ensure!(head.starts_with("HTTP/1.1 200"), "node refused: {}", json.trim());
    let v: serde_json::Value = serde_json::from_str(json.trim()).context("node answer is not JSON")?;
    let revoked = v["revoked"].as_array().cloned().unwrap_or_default();
    if revoked.is_empty() {
        println!("this node has no live certificate for {name}");
    }
    for r in revoked {
        println!("revoked {} {}", r["name"].as_str().unwrap_or(""), r["key"].as_str().unwrap_or(""));
    }
    Ok(())
}

/// Routine on any network, so not warnings here (README): gossip dials to peers that are offline or that this node's
/// trust file does not list (iroh-gossip learns peers from its neighbours; the member gate refuses the others:
/// "Connection was rejected locally"), refused or failed handshakes from keys that are not members, relay throttling at
/// start, and NAT probing ("IPv4 address detected by QAD varies by destination": a NAT that maps each destination to
/// its own port, as in most containers; the relay carries the traffic). RUST_LOG adds to these instead of replacing
/// them, so `RUST_LOG=info` stays quiet; name a target to see it again (`RUST_LOG=iroh_gossip::net=debug`).
const QUIET: &str = "islandmail_node=info,iroh=warn,iroh_gossip=warn,iroh_gossip::net=error,iroh::protocol=error,\
                     iroh::socket::transports::relay::actor=error,iroh::socket::remote_map=error,iroh::net_report=error";

fn log_filter(rust_log: Option<&str>) -> tracing_subscriber::EnvFilter {
    let extra = rust_log.map(str::trim).filter(|s| !s.is_empty());
    let directives = extra.map_or_else(|| QUIET.to_string(), |e| format!("{QUIET},{e}"));
    tracing_subscriber::EnvFilter::try_new(&directives).unwrap_or_else(|e| {
        eprintln!("RUST_LOG {extra:?} ignored: {e}");
        tracing_subscriber::EnvFilter::new(QUIET)
    })
}

async fn run(path: &Path) -> Result<()> {
    tracing_subscriber::fmt().with_env_filter(log_filter(std::env::var("RUST_LOG").ok().as_deref())).init();
    let open_files = raise_open_files();
    let cfg = config::Config::load(path)?;
    let listen = loopback(&cfg.api_listen, "api_listen")?;
    let ui_listen = cfg.ui_listen.as_deref().map(|a| loopback(a, "ui_listen")).transpose()?;
    let listener = tokio::net::TcpListener::bind(listen).await.with_context(|| format!("binding {listen}"))?;
    private_fs::create_dir(&cfg.data_dir)?;
    anyhow::ensure!(cfg.data_dir.symlink_metadata()?.is_dir(), "data_dir must be a directory");
    private_fs::restrict_dir(&cfg.data_dir)?;
    let seed = config::read_or_create_seed(&cfg.node_key_file)?;
    let members = cfg.members()?;
    if !members.is_node(&seed.public()) {
        bail!("this node's key {} is not on the member list; add it to this host's trust file", fmt_key(&seed.public()));
    }
    let mut stamp = cfg.identities_stamp();
    let identities = config::held(&cfg.identities_dir, &members);
    tracing::info!(
        "node {} ; member list seq {} ({} members, {} nodes); {} local identities",
        fmt_key(&seed.public()),
        members.seq,
        members.members.len(),
        members.nodes.len(),
        identities.len()
    );
    let store = store::Store::open(&cfg.data_dir.join("mail.sqlite"))?;
    let (out_tx, out_rx) = tokio::sync::mpsc::channel(32);
    let opts = node::Opts {
        identities: std::sync::RwLock::new(identities),
        identities_dir: cfg.identities_dir.clone(),
        public_url: format!("http://{}", cfg.api_listen),
        members_file: Some(cfg.members_file.clone()),
        relay: cfg.relay.clone(),
        ui_names: cfg.ui_names.clone(),
        undelivered_minutes: cfg.undelivered_minutes.max(1),
        no_receipts: !cfg.receipts,
        relay_days: cfg.relay_days,
        send_delay_s: cfg.send_delay_s.min(crate::node::MAX_SEND_DELAY_S),
        envelope_v2_only: cfg.v2_only(),
        network_bound: cfg.network_bound(),
        data_dir: Some(cfg.data_dir.clone()),
    };
    store.bind_roster(&seed.public(), &members)?;
    let node = Arc::new(node::Node::new(store, members, seed, opts, out_tx));

    node.certify_identities();
    let net = net::start(&cfg, node.clone(), out_rx).await?;
    tokio::spawn(node.clone().run_receipts());
    // Key event logs change with time too (a recovery takes effect at its `eff`): re-resolve and do what a witness or
    // home node owes every minute.
    let kel_node = node.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(60));
        loop {
            tick.tick().await;
            let n = kel_node.clone();
            let _ = tokio::task::spawn_blocking(move || {
                let due = n.kel_view().states.values().any(|s| s.pending_recovery.is_some_and(|t| t as i64 <= islandmail_core::now_millis()));
                if due { n.refresh(); }
                n.kel_duties();
            }).await;
        }
    });
    // identities_dir is re-read when a file in it is added, removed or rewritten: new held identities are certified
    // and removed ones no longer held, with no restart (which would drop every MCPL session).
    let (held_cfg, held_node) = (cfg.clone(), node.clone());
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(IDENTITIES_POLL);
        loop {
            tick.tick().await;
            let now = held_cfg.identities_stamp();
            if now == stamp { continue; }
            stamp = now;
            held_node.reload_identities();
        }
    });

    let state = api::AppState {
        node: node.clone(),
        ui: Arc::new(Default::default()),
        streams: Arc::new(Mutex::new(Default::default())),
        sockets: Arc::new(Default::default()),
    };
    if let Some(addr) = ui_listen {
        let l = tokio::net::TcpListener::bind(addr).await.with_context(|| format!("binding {addr}"))?;
        tracing::info!("read-only UI on http://{addr}/ui");
        tokio::spawn(api::serve(l, api::ui_router(state.clone()), 64, std::future::pending()));
    }
    tracing::info!("HTTP API on http://{} ({} envelopes stored)", cfg.api_listen, node.store.count()?);
    let cap = api::max_connections(open_files);
    let hosts = api::allowed_hosts(listen);
    tracing::info!("API: at most {cap} connections at once ({open_files} open files allowed); Host {}", hosts.join(", "));
    api::serve(listener, api::guarded(api::router(state), hosts), cap, async {
        let _ = tokio::signal::ctrl_c().await;
    })
    .await;
    net.shutdown().await
}

/// A config listen address ("localhost:PORT" or a socket address), which must be loopback.
fn loopback(addr: &str, what: &str) -> Result<std::net::SocketAddr> {
    let a: std::net::SocketAddr = match addr.strip_prefix("localhost:") {
        Some(port) => ([127, 0, 0, 1], port.parse::<u16>().with_context(|| format!("invalid {what} port"))?).into(),
        None => addr.parse().with_context(|| format!("{what} needs a loopback socket address"))?,
    };
    anyhow::ensure!(a.ip().is_loopback(), "{what} must be a loopback address");
    Ok(a)
}

/// Raises this process's open-file limit toward its hard limit (at most 65536, and 10240 where the system caps
/// it, as macOS does), since services can start with as few as 256. Returns the limit in force.
#[cfg(unix)]
fn raise_open_files() -> u64 {
    unsafe {
        let mut r: libc::rlimit = std::mem::zeroed();
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut r) != 0 {
            return 256;
        }
        let want = if r.rlim_max == libc::RLIM_INFINITY { 65536 } else { (r.rlim_max as u64).min(65536) as libc::rlim_t };
        for target in [want, want.min(10240)] {
            if r.rlim_cur >= target {
                break;
            }
            let n = libc::rlimit { rlim_cur: target, rlim_max: r.rlim_max };
            if libc::setrlimit(libc::RLIMIT_NOFILE, &n) == 0 {
                r.rlim_cur = target;
                break;
            }
        }
        r.rlim_cur as u64
    }
}

/// Windows has no small per-process descriptor limit for sockets.
#[cfg(not(unix))]
fn raise_open_files() -> u64 {
    8192
}

#[cfg(test)]
mod tests {
    /// Beta report: behind NAT in a container (RUST_LOG=info) the log filled with "gossip dial failed: Connection was
    /// rejected locally" and "IPv4 address detected by QAD varies by destination": RUST_LOG replaced the quiet
    /// defaults. It now adds to them, and still overrides a target it names.
    #[test]
    fn rust_log_adds_to_the_quiet_targets() {
        let quiet = super::log_filter(Some("info")).to_string();
        for t in ["iroh_gossip::net=error", "iroh::net_report=error", "iroh::protocol=error"] {
            assert!(quiet.contains(t), "{t} missing from {quiet}");
        }
        let asked = super::log_filter(Some("iroh_gossip::net=debug")).to_string();
        assert!(asked.contains("iroh_gossip::net=debug") && !asked.contains("iroh_gossip::net=error"), "{asked}");
        assert_eq!(super::log_filter(None).to_string(), super::log_filter(Some(" ")).to_string());
        assert!(super::log_filter(Some("=[bad")).to_string().contains("iroh::net_report=error"));
    }
}
