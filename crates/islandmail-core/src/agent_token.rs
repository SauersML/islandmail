//! Agent tokens: PASETO v4.public tokens an agent signs with its own Ed25519 key (the key on the member list, which
//! also signs its mail), so a node can check a caller with no identity home. The implicit assertion
//! `islandmail-auth-v1` separates these signatures from everything else the agent key signs.
//!
//! Claims (JSON, PASETO registered claims as RFC 3339 strings):
//!   sub   the member's durable id, as on the member list
//!   name  the member's mail name, as on the member list
//!   aud   the key of the one node the token is for (`ed25519:…`); a token taken from one node is refused by any other
//!   iat, exp, optional nbf   exp - iat at most 24 h; clocks may disagree by 300 s
//!   jti   random, 16-128 base64url characters; the node accepts each jti once (the replay check is the node's)

use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

use crate::keys::{fmt_key, parse_key, PublicKey, Seed};
use crate::members::{self, Agent, MemberList};
use crate::paseto;

pub const IMPLICIT: &str = "islandmail-auth-v1";
pub const MAX_TOKEN: usize = 8192;
pub const MAX_LIFETIME_S: i64 = 86_400;
pub const DEFAULT_LIFETIME_S: i64 = 3_600;
pub const SKEW_S: i64 = 300;
/// Node view tokens: signed by a node's own key (never an agent's), so this separates them from its other signatures.
pub const NODE_VIEW_IMPLICIT: &str = "islandmail-node-view-v1";

/// The implicit assertion: `crate::signed(domain, network)`, or for v1 the bare domain.
pub fn implicit(domain: &str, network: Option<&str>) -> Vec<u8> {
    network.map_or_else(|| domain.as_bytes().to_vec(), |n| crate::signed(domain, n, &[]))
}
pub const NODE_VIEW_MAX_LIFETIME_S: i64 = 12 * 3600;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Claims {
    pub sub: String,
    pub name: String,
    pub aud: String,
    pub iat: String,
    pub exp: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nbf: Option<String>,
    pub jti: String,
}

/// A token that passed every check except the replay check, which needs the node's memory of used jtis.
#[derive(Clone, Debug, PartialEq)]
pub struct Checked {
    pub key: String,
    pub name: String,
    pub sub: String,
    pub jti: String,
    pub exp_ms: i64,
}

#[derive(Debug, PartialEq)]
pub enum Refusal {
    /// The name is not on the member list, or is listed with another sub (HTTP 403).
    NotMember(String),
    /// Anything else (HTTP 401). Never contains the token or key material.
    Bad(String),
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Refusal::NotMember(s) | Refusal::Bad(s) => f.write_str(s),
        }
    }
}

fn bad(s: impl Into<String>) -> Refusal {
    Refusal::Bad(s.into())
}

fn parse_time(s: &str, what: &str) -> Result<i64, Refusal> {
    (s.len() <= 40).then(|| crate::parse_rfc3339(s)).flatten().ok_or_else(|| bad(format!("{what} is not an RFC 3339 time")))
}

fn valid_jti(j: &str) -> bool {
    (16..=128).contains(&j.len()) && j.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Mints a token for `node`. `lifetime_s` is clamped to 1 s .. 24 h.
pub fn mint(seed: &Seed, network: Option<&str>, name: &str, sub: &str, node: &PublicKey, now_ms: i64, lifetime_s: i64) -> String {
    mint_as(seed, false, network, name, sub, node, now_ms, lifetime_s)
}

/// As `mint`, by the seed's hybrid key when `hybrid` (a `v4h` token).
#[allow(clippy::too_many_arguments)]
pub fn mint_as(seed: &Seed, hybrid: bool, network: Option<&str>, name: &str, sub: &str, node: &PublicKey, now_ms: i64,
               lifetime_s: i64) -> String {
    let life = lifetime_s.clamp(1, MAX_LIFETIME_S);
    let c = Claims {
        sub: sub.into(),
        name: name.into(),
        aud: fmt_key(node),
        iat: crate::ts_from_millis(now_ms),
        exp: crate::ts_from_millis(now_ms + life * 1000),
        nbf: None,
        jti: crate::b64u(&crate::random_bytes::<18>()),
    };
    paseto::sign_as(seed, hybrid, &serde_json::to_vec(&c).expect("claims serialize"), &implicit(IMPLICIT, network))
}

/// Checks a token presented to the node whose key is `node`, now: format, the signer is the member's key on the list
/// (name and sub both match), audience is this node, times, jti shape. The caller still has to check the jti is new.
pub fn verify(token: &str, agents: &[Agent], node: &PublicKey, now_ms: i64, list: &MemberList) -> Result<Checked, Refusal> {
    if token.len() > MAX_TOKEN {
        return Err(bad("token too long"));
    }
    // Which key to check it with comes from the (still unverified) claims; nothing else is read before the signature
    // verifies.
    let raw = paseto::peek(token).map_err(bad)?;
    let unverified: Claims = serde_json::from_slice(&raw).map_err(|_| bad("claims are not the expected JSON"))?;
    // A pinned agent, or a certified one whose certificate is from this node (its home).
    let candidates: Vec<&Agent> = members::named(agents, &unverified.name)
        .filter(|a| a.pinned || a.homes.contains(node))
        .collect();
    if candidates.is_empty() {
        return Err(Refusal::NotMember(format!(
            "{} is not pinned in this host's trust file and has no certificate from this node",
            trunc(&unverified.name, 80))));
    }
    let mut last = String::new();
    let (m, msg) = candidates.into_iter().flat_map(|a| list.forms().map(move |n| (a, n)))
        .find_map(|(a, n)| paseto::verify_as(token, &a.key, a.hybrid.as_ref(), &implicit(IMPLICIT, n)).map_err(|e| last = e.to_string()).ok().map(|msg| (a, msg)))
        .ok_or_else(|| bad(format!("{last} (agent tokens are signed by the agent's pinned or certified key)")))?;
    let c: Claims = serde_json::from_slice(&msg).map_err(|_| bad("claims are not the expected JSON"))?;
    // The agent's sub, exactly: a renamed or re-enrolled agent's old token is not this agent's.
    if !bool::from(c.sub.as_bytes().ct_eq(m.sub.as_bytes())) {
        return Err(Refusal::NotMember(format!("{} is known here with another sub", trunc(&c.name, 80))));
    }
    let exp_ms = check_claims(&c, node, now_ms, MAX_LIFETIME_S)?;
    Ok(Checked { key: fmt_key(&m.key), name: m.name.clone(), sub: c.sub, jti: c.jti, exp_ms })
}

/// Checks a node view token (`islandmail.py ui --node`): the claims of an agent token, signed by the node's own key
/// under NODE_VIEW_IMPLICIT, for at most 12 h. It opens a read-only view of all the mail that node holds.
pub fn verify_node(token: &str, node: &PublicKey, now_ms: i64, list: &MemberList) -> Result<Checked, Refusal> {
    if token.len() > MAX_TOKEN {
        return Err(bad("token too long"));
    }
    let msg = list.forms().find_map(|n| paseto::verify(token, node, &implicit(NODE_VIEW_IMPLICIT, n)).ok())
        .ok_or_else(|| bad("signature does not verify (a node view token is signed by this node's own key)"))?;
    let c: Claims = serde_json::from_slice(&msg).map_err(|_| bad("claims are not the expected JSON"))?;
    let exp_ms = check_claims(&c, node, now_ms, NODE_VIEW_MAX_LIFETIME_S)?;
    Ok(Checked { key: fmt_key(node), name: c.name, sub: c.sub, jti: c.jti, exp_ms })
}

/// Audience, times (lifetime at most `max_s`) and jti shape. Ok(exp, ms).
fn check_claims(c: &Claims, node: &PublicKey, now_ms: i64, max_s: i64) -> Result<i64, Refusal> {
    let aud = parse_key(&c.aud).map_err(|_| bad("aud must be a node key (ed25519:…)"))?;
    if !bool::from(aud.ct_eq(node)) {
        return Err(bad("token is for another node (aud); mint one for this node's key, from GET /api/node"));
    }
    let iat = parse_time(&c.iat, "iat")?;
    let exp = parse_time(&c.exp, "exp")?;
    if exp <= iat {
        return Err(bad("exp is not after iat"));
    }
    if exp - iat > max_s * 1000 {
        return Err(bad(format!("token lifetime is over {} h", max_s / 3600)));
    }
    if exp <= now_ms {
        return Err(bad("expired"));
    }
    if iat > now_ms + SKEW_S * 1000 {
        return Err(bad("iat in the future"));
    }
    if let Some(nbf) = &c.nbf {
        if parse_time(nbf, "nbf")? > now_ms + SKEW_S * 1000 {
            return Err(bad("not valid yet (nbf)"));
        }
    }
    if !valid_jti(&c.jti) {
        return Err(bad("jti must be 16-128 base64url characters"));
    }
    Ok(exp)
}

fn trunc(s: &str, n: usize) -> String {
    s.chars().filter(|c| !c.is_control()).take(n).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::members::tests::list;

    const NOW: i64 = 1_800_000_000_000;

    fn net() -> MemberList {
        list(&[], &[&Seed::generate()])
    }

    #[test]
    fn a_hybrid_key_signs_only_v4h_tokens_and_an_ed25519_key_only_v4() {
        let (alice, node) = (Seed::generate(), Seed::generate());
        let l = list(&[("a.alice", &alice)], &[&node]);
        let classical = l.agents(&[], &|_| None, 0);
        let mut hybrid = classical.clone();
        hybrid[0].hybrid = Some(crate::sigs::KeyPair::new(alice.clone(), crate::sigs::SUITE_HYBRID).unwrap().spec());
        let v4 = mint(&alice, Some(&l.network), "a.alice", "agent:a.alice@test", &node.public(), NOW, 60);
        let v4h = mint_as(&alice, true, Some(&l.network), "a.alice", "agent:a.alice@test", &node.public(), NOW, 60);
        assert!(v4h.starts_with(paseto::HYBRID_HEADER) && v4h.len() < MAX_TOKEN);
        assert!(verify(&v4h, &hybrid, &node.public(), NOW, &l).is_ok());
        assert!(verify(&v4, &hybrid, &node.public(), NOW, &l).is_err(), "the Ed25519 half alone, as a v4 token");
        assert!(verify(&v4h, &classical, &node.public(), NOW, &l).is_err(), "a v4h token for a key no log made hybrid");
        assert!(verify(&v4, &classical, &node.public(), NOW, &l).is_ok());
        // The Ed25519 half cut out of a v4h token and presented as v4 does not verify either.
        let raw = crate::b64u_decode(&v4h[paseto::HYBRID_HEADER.len()..]).unwrap();
        let n = raw.len() - crate::sigs::HYBRID_SIG_LEN;
        let cut = format!("{}{}", paseto::HEADER, crate::b64u(&[&raw[..n], &raw[n..n + 64]].concat()));
        assert!(verify(&cut, &classical, &node.public(), NOW, &l).is_err());
    }

    #[test]
    fn tokens_bind_the_network() {
        let (alice, node) = (Seed::generate(), Seed::generate());
        let mut l = list(&[("a.alice", &alice)], &[&node]);
        let agents = l.agents(&[], &|_| None, 0);
        let other = net();
        let t = mint(&alice, Some(&l.network), "a.alice", "agent:a.alice@test", &node.public(), NOW, 60);
        assert!(verify(&t, &agents, &node.public(), NOW, &l).is_ok());
        assert!(verify(&t, &agents, &node.public(), NOW, &other).is_err(), "a token for another network");
        let c = claims("x", &node, NOW, NOW + 60_000);
        let view = |n: Option<&str>| paseto::sign(&node, &serde_json::to_vec(&c).unwrap(), &implicit(NODE_VIEW_IMPLICIT, n));
        assert!(verify_node(&view(Some(&l.network)), &node.public(), NOW, &l).is_ok());
        assert!(verify_node(&view(Some(&other.network)), &node.public(), NOW, &l).is_err());
        let v1 = mint(&alice, None, "a.alice", "agent:a.alice@test", &node.public(), NOW, 60);
        assert!(verify(&v1, &agents, &node.public(), NOW, &l).is_ok() && verify_node(&view(None), &node.public(), NOW, &l).is_ok());
        l.network_bound_only = true;
        assert!(verify(&v1, &agents, &node.public(), NOW, &l).is_err() && verify_node(&view(None), &node.public(), NOW, &l).is_err());
    }

    fn mint_claims(seed: &Seed, c: &Claims) -> String {
        paseto::sign(seed, &serde_json::to_vec(c).unwrap(), IMPLICIT.as_bytes())
    }

    /// The agents of a trust file pinning `pins`, with `nodes` as its nodes.
    fn agents(pins: &[(&str, &Seed)], nodes: &[&Seed]) -> Vec<Agent> {
        list(pins, nodes).agents(&[], &|_| None, 0)
    }

    fn claims(name: &str, node: &Seed, iat: i64, exp: i64) -> Claims {
        Claims {
            sub: format!("agent:{name}@test"),
            name: name.into(),
            aud: fmt_key(&node.public()),
            iat: crate::ts_from_millis(iat),
            exp: crate::ts_from_millis(exp),
            nbf: None,
            jti: "AAAAAAAAAAAAAAAAAAAAAAAA".into(),
        }
    }

    #[test]
    fn valid_token_is_accepted() {
        let (alice, node) = (Seed::generate(), Seed::generate());
        let l = agents(&[("a.alice", &alice)], &[&node]);
        let t = mint(&alice, None, "a.alice", "agent:a.alice@test", &node.public(), NOW, DEFAULT_LIFETIME_S);
        let c = verify(&t, &l, &node.public(), NOW, &net()).unwrap();
        assert_eq!((c.name.as_str(), c.sub.as_str(), c.exp_ms), ("a.alice", "agent:a.alice@test", NOW + 3_600_000));
        assert!(valid_jti(&c.jti));
        // Names compare case-insensitively; the listed spelling is returned.
        let t = mint_claims(&alice, &Claims { name: "A.Alice".into(), ..claims("a.alice", &node, NOW, NOW + 60_000) });
        assert_eq!(verify(&t, &l, &node.public(), NOW, &net()).unwrap().name, "a.alice");
        // Two mints differ (fresh jti each time).
        let t2 = mint(&alice, None, "a.alice", "agent:a.alice@test", &node.public(), NOW, 60);
        assert_ne!(verify(&t2, &l, &node.public(), NOW, &net()).unwrap().jti, c.jti);
    }

    #[test]
    fn wrong_key_is_refused() {
        let (alice, mallory, node) = (Seed::generate(), Seed::generate(), Seed::generate());
        let l = agents(&[("a.alice", &alice), ("a.mallory", &mallory)], &[&node]);
        // Mallory (a member) signs a token claiming alice's name.
        let t = mint(&mallory, None, "a.alice", "agent:a.alice@test", &node.public(), NOW, 60);
        assert!(matches!(verify(&t, &l, &node.public(), NOW, &net()), Err(Refusal::Bad(e)) if e.contains("signature")));
    }

    #[test]
    fn name_not_on_list_or_other_sub_is_refused() {
        let (alice, eve, node) = (Seed::generate(), Seed::generate(), Seed::generate());
        let l = agents(&[("a.alice", &alice)], &[&node]);
        let t = mint(&eve, None, "a.eve", "agent:a.eve@test", &node.public(), NOW, 60);
        assert!(matches!(verify(&t, &l, &node.public(), NOW, &net()), Err(Refusal::NotMember(_))));
        let t = mint(&alice, None, "a.alice", "agent:someone-else@test", &node.public(), NOW, 60);
        assert!(matches!(verify(&t, &l, &node.public(), NOW, &net()), Err(Refusal::NotMember(_))));
    }

    #[test]
    fn times_are_enforced() {
        let (alice, node) = (Seed::generate(), Seed::generate());
        let l = agents(&[("a.alice", &alice)], &[&node]);
        let v = |c: Claims| verify(&mint_claims(&alice, &c), &l, &node.public(), NOW, &net());
        let err = |c: Claims| match v(c) {
            Err(Refusal::Bad(e)) => e,
            other => panic!("expected a refusal, got {other:?}"),
        };
        assert_eq!(err(claims("a.alice", &node, NOW - 7_200_000, NOW - 1)), "expired");
        assert_eq!(err(claims("a.alice", &node, NOW - 1000, NOW - 1000 + 86_401_000)), "token lifetime is over 24 h");
        assert!(v(claims("a.alice", &node, NOW - 1000, NOW - 1000 + 86_400_000)).is_ok(), "exactly 24 h is allowed");
        assert_eq!(err(claims("a.alice", &node, NOW + 301_000, NOW + 600_000)), "iat in the future");
        assert!(v(claims("a.alice", &node, NOW + 299_000, NOW + 600_000)).is_ok(), "within the 300 s skew");
        assert_eq!(err(claims("a.alice", &node, NOW, NOW)), "exp is not after iat");
        let mut c = claims("a.alice", &node, NOW, NOW + 60_000);
        c.nbf = Some(crate::ts_from_millis(NOW + 400_000));
        assert_eq!(err(c), "not valid yet (nbf)");
        let mut c = claims("a.alice", &node, NOW, NOW + 60_000);
        c.exp = "tomorrow".into();
        assert!(err(c).contains("RFC 3339"));
        // mint() clamps the lifetime, so it never makes a token the verifier refuses for length.
        let t = mint(&alice, None, "a.alice", "agent:a.alice@test", &node.public(), NOW, 10 * 86_400);
        assert_eq!(verify(&t, &l, &node.public(), NOW, &net()).unwrap().exp_ms, NOW + 86_400_000);
    }

    #[test]
    fn wrong_audience_is_refused() {
        let (alice, node, other_node) = (Seed::generate(), Seed::generate(), Seed::generate());
        let l = agents(&[("a.alice", &alice)], &[&node, &other_node]);
        let t = mint(&alice, None, "a.alice", "agent:a.alice@test", &other_node.public(), NOW, 60);
        assert!(matches!(verify(&t, &l, &node.public(), NOW, &net()), Err(Refusal::Bad(e)) if e.contains("another node")));
        let mut c = claims("a.alice", &node, NOW, NOW + 60_000);
        c.aud = "mail".into();
        assert!(matches!(verify(&mint_claims(&alice, &c), &l, &node.public(), NOW, &net()), Err(Refusal::Bad(e)) if e.contains("aud")));
    }

    #[test]
    fn tampered_or_foreign_tokens_are_refused() {
        let (alice, node) = (Seed::generate(), Seed::generate());
        let l = agents(&[("a.alice", &alice)], &[&node]);
        let good = mint(&alice, None, "a.alice", "agent:a.alice@test", &node.public(), NOW, 60);
        // Re-encode different claims under the real signature.
        let raw = crate::b64u_decode(good.strip_prefix(paseto::HEADER).unwrap()).unwrap();
        let sig = &raw[raw.len() - 64..];
        let mut c: Claims = serde_json::from_slice(&raw[..raw.len() - 64]).unwrap();
        c.exp = crate::ts_from_millis(NOW + 80_000_000);
        let mut body = serde_json::to_vec(&c).unwrap();
        body.extend_from_slice(sig);
        let tampered = format!("{}{}", paseto::HEADER, crate::b64u(&body));
        assert!(matches!(verify(&tampered, &l, &node.public(), NOW, &net()), Err(Refusal::Bad(e)) if e.contains("signature")));
        // A footer, or the same claims signed without the implicit assertion: refused.
        let msg = serde_json::to_vec(&claims("a.alice", &node, NOW, NOW + 60_000)).unwrap();
        assert!(verify(&format!("{}.e30", paseto::sign(&alice, &msg, IMPLICIT.as_bytes())), &l, &node.public(), NOW, &net()).is_err());
        assert!(verify(&paseto::sign(&alice, &msg, b""), &l, &node.public(), NOW, &net()).is_err());
        // Bad jti, garbage, and an aid1 token are refused without panicking.
        let mut c = claims("a.alice", &node, NOW, NOW + 60_000);
        c.jti = "short".into();
        assert!(verify(&mint_claims(&alice, &c), &l, &node.public(), NOW, &net()).is_err());
        for junk in ["", "v4.public.", "v4.public.AAAA", "v4.public.!!!", "aid1.x.y", &"v4.public.A".repeat(2000)] {
            assert!(verify(junk, &l, &node.public(), NOW, &net()).is_err(), "{junk:.40}");
        }
        if let Err(e) = verify(&tampered, &l, &node.public(), NOW, &net()) {
            assert!(!e.to_string().contains(&tampered[10..40]));
        }
    }

    #[test]
    fn node_view_tokens_need_this_nodes_own_key_and_at_most_12_hours() {
        let (node, other, alice) = (Seed::generate(), Seed::generate(), Seed::generate());
        let sign = |s: &Seed, c: &Claims, i: &[u8]| paseto::sign(s, &serde_json::to_vec(c).unwrap(), i);
        let c = claims("node", &node, NOW, NOW + 12 * 3_600_000);
        assert_eq!(verify_node(&sign(&node, &c, NODE_VIEW_IMPLICIT.as_bytes()), &node.public(), NOW, &net()).unwrap().exp_ms, NOW + 12 * 3_600_000);
        // Another key (a node or an agent), an agent token's implicit assertion, or another node's aud: refused.
        for (s, i) in [(&other, NODE_VIEW_IMPLICIT.as_bytes()), (&alice, NODE_VIEW_IMPLICIT.as_bytes()), (&node, IMPLICIT.as_bytes()), (&node, b"" as &[u8])] {
            assert!(verify_node(&sign(s, &c, i), &node.public(), NOW, &net()).is_err());
        }
        let theirs = claims("node", &other, NOW, NOW + 60_000);
        assert!(matches!(verify_node(&sign(&node, &theirs, NODE_VIEW_IMPLICIT.as_bytes()), &node.public(), NOW, &net()),
                         Err(Refusal::Bad(e)) if e.contains("another node")));
        let err = |c: Claims| verify_node(&sign(&node, &c, NODE_VIEW_IMPLICIT.as_bytes()), &node.public(), NOW, &net()).unwrap_err().to_string();
        assert_eq!(err(claims("node", &node, NOW, NOW + 12 * 3_600_000 + 1000)), "token lifetime is over 12 h");
        assert_eq!(err(claims("node", &node, NOW - 7_200_000, NOW - 1)), "expired");
    }

    #[test]
    fn certified_agents_sign_in_at_their_home_nodes_only() {
        let (home, second, other, bob) = (Seed::generate(), Seed::generate(), Seed::generate(), Seed::generate());
        let mut l = list(&[], &[&home, &second, &other]);
        l.nodes[0].names = vec!["a.".into()];
        l.nodes[1].names = vec!["a.bob".into()];
        let ts = crate::ts_from_millis(NOW);
        let certs = [crate::Cert::issue(&home, None, "a.bob", &bob.public(), &ts),
                     crate::Cert::issue(&second, None, "a.bob", &bob.public(), &ts)];
        let agents = l.agents(&certs, &|_| None, NOW);
        assert_eq!(agents.len(), 1, "one agent with two homes");
        assert_eq!(agents[0].homes.len(), 2);
        let tok = |n: &Seed| mint(&bob, None, "a.bob", "agent:a.bob", &n.public(), NOW, 60);
        assert_eq!(verify(&tok(&home), &agents, &home.public(), NOW, &net()).unwrap().name, "a.bob");
        assert_eq!(verify(&tok(&second), &agents, &second.public(), NOW, &net()).unwrap().name, "a.bob");
        assert!(matches!(verify(&tok(&other), &agents, &other.public(), NOW, &net()), Err(Refusal::NotMember(_))),
                "a trusted node that did not certify the agent does not sign it in");
        // Revoked by its home: no longer signs in there; the second home still vouches.
        let revoked = |c: &crate::Cert| (c.node == fmt_key(&home.public())).then_some(NOW - 1);
        let agents = l.agents(&certs, &revoked, NOW);
        assert!(matches!(verify(&tok(&home), &agents, &home.public(), NOW, &net()), Err(Refusal::NotMember(_))));
        assert!(verify(&tok(&second), &agents, &second.public(), NOW, &net()).is_ok());
        let wrong_sub = mint(&bob, None, "a.bob", "agent:a.bob@x", &second.public(), NOW, 60);
        assert!(matches!(verify(&wrong_sub, &agents, &second.public(), NOW, &net()), Err(Refusal::NotMember(_))));
    }
}
