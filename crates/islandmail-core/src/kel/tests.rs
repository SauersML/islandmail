use super::*;
use crate::sigs::SUITE_HYBRID;

const T0: u64 = 1_765_000_000_000;
const DAY: u64 = 86_400_000;
/// The network the test logs belong to (a trust file's `network`, decoded).
const NET: Digest = [7; 32];

fn kp(i: u8) -> KeyPair {
    KeyPair::ed25519(Seed::from_bytes([i; 32]))
}

fn hyb(i: u8) -> KeyPair {
    KeyPair::new(Seed::from_bytes([i; 32]), SUITE_HYBRID).unwrap()
}

fn node(i: u8) -> Seed {
    Seed::from_bytes([200 + i; 32])
}

fn witnesses(n: u8) -> Witnesses {
    Witnesses::new((0..n).map(|i| node(i).public()).collect()).unwrap()
}

/// An agent: its log so far, its current key and its committed rotation key.
struct Agent {
    log: Log,
    cur: KeyPair,
    next: KeyPair,
    head: Event,
}

impl Agent {
    fn new(cur: KeyPair, next: KeyPair, w: Witnesses) -> Agent {
        Agent::on(NET, cur, next, w)
    }

    fn on(net: Digest, cur: KeyPair, next: KeyPair, w: Witnesses) -> Agent {
        let mut e = Event::inception(net, "a.bob", "agent:a.bob", &cur.spec(), commitment(&next.spec()), w, T0).unwrap();
        e.sign(ROLE_KEY, &cur);
        let mut log = Log::default();
        log.add(Object::Event(e.clone()));
        Agent { log, cur, next, head: e }
    }

    fn state(&self, now: u64) -> State {
        self.log.resolve(&self.head.aid, now).unwrap()
    }

    /// A signed rotation from the current state (not added to the log).
    fn rotation(&self, key: &KeyPair, next: &KeyPair, w: Witnesses, cosigned: bool, ts: u64) -> Event {
        let s = self.state(ts);
        let mut e = Event::rotation(&s, &self.next.spec(), &key.spec(), commitment(&next.spec()), w, cosigned, ts).unwrap();
        e.sign(ROLE_KEY, key);
        e.sign(ROLE_REVEAL, &self.next);
        if cosigned {
            e.sign(ROLE_PRIOR, &self.cur);
        }
        e
    }

    fn receipt(&mut self, e: &Event, witnesses: &[u8], ts: u64) {
        for &i in witnesses {
            self.log.add(Object::Receipt(Receipt::sign(&node(i), RECEIPT, e, ts)));
        }
    }

    fn vouch(&mut self, e: &Event, witnesses: &[u8], ts: u64) {
        for &i in witnesses {
            self.log.add(Object::Receipt(Receipt::sign(&node(i), VOUCH, e, ts)));
        }
    }

    /// Rotate and receipt by the first `tr` witnesses.
    fn rotate(&mut self, key: KeyPair, next: KeyPair, ts: u64) -> Event {
        let w = self.state(ts).witnesses.clone();
        let e = self.rotation(&key, &next, w.clone(), true, ts);
        self.log.add(Object::Event(e.clone()));
        let tr: Vec<u8> = (0..w.tr).collect();
        self.receipt(&e, &tr, ts + 1);
        self.cur = key;
        self.next = next;
        self.head = e.clone();
        e
    }

    fn recovery(&self, key: &KeyPair, next: &KeyPair, ts: u64) -> Event {
        let s = self.state(ts);
        let mut e = Event::recovery(&s, &key.spec(), commitment(&next.spec()), s.witnesses.clone(), ts).unwrap();
        e.sign(ROLE_KEY, key);
        e
    }
}

fn roundtrip(o: &Object) {
    let b = o.encode();
    assert_eq!(&Object::decode(&b).unwrap(), o);
}

/* Formats and vectors */

/// Fixed keys, times and (all zero) ML-DSA randomness, so every object is byte-exact.
fn vector_objects() -> Vec<(&'static str, Object)> {
    let rnd = [0u8; 32];
    let w = Witnesses::new((0..5).map(|i| node(i).public()).collect()).unwrap();
    let (k0, r1, k1, r2) = (kp(1), kp(2), kp(3), kp(4));
    let (k2, r3, k3, r4, k4, r5) = (hyb(5), hyb(6), hyb(7), hyb(8), hyb(9), hyb(10));
    let name = "agent.example-twenty";
    assert_eq!(name.len(), 20);
    let mut icp = Event::inception(NET, name, &format!("agent:{name}"), &k0.spec(), commitment(&r1.spec()), w.clone(), T0).unwrap();
    icp.sign_with_rnd(ROLE_KEY, &k0, &rnd);
    let follow = |prev: &Event, payload: Payload, ts: u64| Event {
        net: prev.net, aid: prev.aid, sn: prev.sn + 1, prev: prev.digest(), ts, payload, sigs: vec![] };
    let mut rot1 = follow(&icp, Payload::Rotation { reveal: r1.spec(), key: k1.spec(), next: commitment(&r2.spec()),
                                                    witnesses: w.clone(), cosigned: true }, T0 + DAY);
    for (role, k) in [(ROLE_KEY, &k1), (ROLE_REVEAL, &r1), (ROLE_PRIOR, &k0)] {
        rot1.sign_with_rnd(role, k, &rnd);
    }
    let mut rot2 = follow(&rot1, Payload::Rotation { reveal: r2.spec(), key: k2.spec(), next: commitment(&r3.spec()),
                                                     witnesses: w.clone(), cosigned: true }, T0 + 2 * DAY);
    for (role, k) in [(ROLE_KEY, &k2), (ROLE_REVEAL, &r2), (ROLE_PRIOR, &k1)] {
        rot2.sign_with_rnd(role, k, &rnd);
    }
    let mut rot3 = follow(&rot2, Payload::Rotation { reveal: r3.spec(), key: k3.spec(), next: commitment(&r4.spec()),
                                                     witnesses: w.clone(), cosigned: true }, T0 + 3 * DAY);
    for (role, k) in [(ROLE_KEY, &k3), (ROLE_REVEAL, &r3), (ROLE_PRIOR, &k2)] {
        rot3.sign_with_rnd(role, k, &rnd);
    }
    let mut rec = follow(&rot3, Payload::Recovery { key: k4.spec(), next: commitment(&r5.spec()), witnesses: w.clone(),
                                                    eff: T0 + 4 * DAY + RECOVERY_WAIT_MS }, T0 + 4 * DAY);
    rec.sign_with_rnd(ROLE_KEY, &k4, &rnd);
    let receipt = Receipt::sign(&node(0), RECEIPT, &rot1, T0 + DAY + 1000);
    let vouch = Receipt::sign(&node(1), VOUCH, &rec, T0 + 4 * DAY + 1000);
    let kill_ed = Kill::sign_with_rnd(&k0, &icp, T0 + DAY / 2, T0 + DAY / 4, &rnd).unwrap();
    let kill_hyb = Kill::sign_with_rnd(&k3, &rot3, T0 + 3 * DAY + 5000, T0 + 3 * DAY, &rnd).unwrap();
    vec![
        ("inception_ed25519_5_witnesses", Object::Event(icp)),
        ("rotation_ed25519_to_ed25519_cosigned", Object::Event(rot1)),
        ("rotation_ed25519_to_hybrid_cosigned", Object::Event(rot2)),
        ("rotation_hybrid_to_hybrid_cosigned", Object::Event(rot3)),
        ("recovery_hybrid_5_witnesses", Object::Event(rec)),
        ("receipt", Object::Receipt(receipt)),
        ("vouch", Object::Receipt(vouch)),
        ("kill_ed25519", Object::Kill(kill_ed)),
        ("kill_hybrid", Object::Kill(kill_hyb)),
    ]
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

const VECTORS: &str = "tests/data/kel_vectors.json";

/// The checked-in vectors are exactly what this code writes, parse back to the same objects, and have the sizes the
/// design note's table gives. `ISLANDMAIL_WRITE_VECTORS=1 cargo test -p islandmail-core kel::tests::vectors` rewrites them.
#[test]
fn vectors() {
    let objs = vector_objects();
    let mut out = serde_json::Map::new();
    out.insert("source".into(), "islandmail-core kel::tests::vector_objects (seeds [i; 32], ML-DSA randomness all zero)".into());
    for (name, o) in &objs {
        roundtrip(o);
        let mut v = serde_json::Map::new();
        v.insert("len".into(), o.encode().len().into());
        if let Object::Event(e) = o {
            v.insert("body_len".into(), e.body().len().into());
            v.insert("digest".into(), hex(&e.digest()).into());
        }
        v.insert("hex".into(), hex(&o.encode()).into());
        out.insert(name.to_string(), v.into());
    }
    let generated = serde_json::to_string_pretty(&serde_json::Value::Object(out)).unwrap() + "\n";
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(VECTORS);
    if std::env::var_os("ISLANDMAIL_WRITE_VECTORS").is_some() {
        std::fs::write(&path, &generated).unwrap();
    }
    let stored: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    for (name, o) in &objs {
        let b = unhex(stored[name]["hex"].as_str().unwrap());
        assert_eq!(b, o.encode(), "{name} differs from the checked-in vector");
        assert_eq!(&Object::decode(&b).unwrap(), o);
    }
    // The sizes in docs/identity-rotation.md.
    let size = |n: &str| objs.iter().find(|(k, _)| *k == n).unwrap().1.encode().len();
    let body = |n: &str| match &objs.iter().find(|(k, _)| *k == n).unwrap().1 { Object::Event(e) => e.body().len(), _ => 0 };
    assert_eq!((body("inception_ed25519_5_witnesses"), size("inception_ed25519_5_witnesses")), (391, 457));
    assert_eq!((body("rotation_ed25519_to_ed25519_cosigned"), size("rotation_ed25519_to_ed25519_cosigned")), (377, 573));
    assert_eq!((body("rotation_ed25519_to_hybrid_cosigned"), size("rotation_ed25519_to_hybrid_cosigned")), (2329, 5834));
    assert_eq!((body("rotation_hybrid_to_hybrid_cosigned"), size("rotation_hybrid_to_hybrid_cosigned")), (4281, 14404));
    assert_eq!((body("recovery_hybrid_5_witnesses"), size("recovery_hybrid_5_witnesses")), (2303, 5678));
    assert_eq!((size("receipt"), size("vouch")), (179, 179));
    assert_eq!((size("kill_ed25519"), size("kill_hybrid")), (154, 3463));
    // The whole chain resolves: rotations receipted by 3 of 5, the recovery vouched by 4 and effective.
    let mut log = Log::from_objects(objs.iter().map(|(_, o)| o.clone()));
    let events: Vec<Event> = objs.iter().filter_map(|(_, o)| match o { Object::Event(e) => Some(e.clone()), _ => None }).collect();
    for e in &events[1..4] {
        for i in 0..3 {
            log.add(Object::Receipt(Receipt::sign(&node(i), RECEIPT, e, e.ts + 10)));
        }
    }
    for i in 0..4 {
        log.add(Object::Receipt(Receipt::sign(&node(i), VOUCH, &events[4], events[4].ts + 10)));
    }
    let s = log.resolve(&events[0].aid, T0 + 4 * DAY + RECOVERY_WAIT_MS).unwrap();
    assert_eq!((s.sn, s.status, s.key.clone()), (4, Status::Live, hyb(9).spec()));
    assert_eq!(s.eras[0].killed, Some(T0 + DAY / 4));
    assert_eq!(s.eras[3].killed, Some(T0 + 3 * DAY));
    let before = log.resolve(&events[0].aid, T0 + 4 * DAY + RECOVERY_WAIT_MS - 1).unwrap();
    assert_eq!((before.sn, before.pending_recovery), (3, Some(T0 + 4 * DAY + RECOVERY_WAIT_MS)));
}

#[test]
fn inception_aid_is_its_digest_and_any_byte_change_fails() {
    let a = Agent::new(kp(1), kp(2), witnesses(3));
    let e = a.head.clone();
    let body = e.body();
    assert_eq!(&body[7..39], &NET, "the network follows the kind");
    assert_eq!(&body[39..71], &[0u8; 32], "inception carries a zero aid");
    assert_eq!(e.aid, blake3::derive_key("islandmail/kel/event/v1", &body));
    assert_eq!(parse_aid(&fmt_aid(&e.aid)).unwrap(), e.aid);
    let s = a.state(T0);
    assert_eq!((s.sn, s.status, s.key.id(), s.name.as_str()), (0, Status::Live, kp(1).spec().id(), "a.bob"));
    let enc = e.encode();
    for i in 0..enc.len() {
        let mut b = enc.clone();
        b[i] ^= 1;
        let Ok(Object::Event(changed)) = Object::decode(&b) else { continue };
        // Parsed: then it is another log (aid) or its signature fails.
        let l = Log::from_objects([Object::Event(changed.clone())]);
        assert!(changed.aid != e.aid || l.resolve(&e.aid, T0).is_err(), "byte {i}");
        assert!(l.resolve(&changed.aid, T0).is_err(), "byte {i} still verifies");
    }
    // Without its K signature.
    let mut bare = e.clone();
    bare.sigs.clear();
    assert!(Log::from_objects([Object::Event(bare)]).resolve(&e.aid, T0).is_err());
    // A nonzero aid in an inception body is refused.
    let mut b = enc.clone();
    b[39] = 1;
    assert!(Event::decode(&b).is_err());
}

#[test]
fn parsers_refuse_bad_shapes() {
    let a = Agent::new(kp(1), kp(2), witnesses(3));
    let enc = a.head.encode();
    assert!(Event::decode(&[&enc[..], &[0]].concat()).is_err(), "trailing bytes");
    for n in 0..enc.len() {
        assert!(Event::decode(&enc[..n]).is_err());
    }
    let mut b = enc.clone();
    b[5] = 2; // version
    assert!(Event::decode(&b).is_err());
    b = enc.clone();
    b[6] = 9; // kind
    assert!(Event::decode(&b).is_err());
    // Unsorted, repeated or too many witnesses; thresholds off the rule.
    let ks: Vec<PublicKey> = (0..3).map(|i| node(i).public()).collect();
    let mut sorted = ks.clone();
    sorted.sort();
    for w in [
        Witnesses { nodes: vec![sorted[1], sorted[0]], tr: 2, tv: 2 },
        Witnesses { nodes: vec![sorted[0], sorted[0]], tr: 2, tv: 2 },
        Witnesses { nodes: sorted.clone(), tr: 1, tv: 2 },
        Witnesses { nodes: sorted.clone(), tr: 2, tv: 1 },
        Witnesses { nodes: sorted.clone(), tr: 2, tv: 4 },
        Witnesses { nodes: vec![], tr: 1, tv: 0 },
    ] {
        assert!(w.check().is_err(), "{w:?}");
        let mut e = a.head.clone();
        if let Payload::Inception { witnesses, .. } = &mut e.payload {
            *witnesses = w;
        }
        assert!(Event::decode(&e.encode()).is_err());
    }
    assert!(Witnesses::new((0..8).map(|i| node(i).public()).collect()).is_err());
    // Roles out of order or repeated, a P signature on an inception.
    let mut e = a.head.clone();
    e.sigs = vec![(ROLE_KEY, e.sigs[0].1.clone()), (ROLE_KEY, e.sigs[0].1.clone())];
    assert!(Event::decode(&e.encode()).is_err());
    e.sigs = vec![(ROLE_PRIOR, vec![0; 64])];
    assert!(Event::decode(&e.encode()).is_err());
    // Receipts and kills: wrong magic, bad signature, cutoff after the kill.
    let r = Receipt::sign(&node(0), RECEIPT, &a.head, T0);
    let mut rb = r.encode();
    rb[50] ^= 1;
    assert!(Receipt::decode(&rb).is_err());
    assert!(Receipt::decode(&enc).is_err());
    assert!(Kill::sign(&a.cur, &a.head, T0, T0 + 1).is_err());
    assert!(Kill::sign(&kp(9), &a.head, T0, T0).is_err(), "only the event's key kills it");
    let k = Kill::sign(&a.cur, &a.head, T0 + 5, T0).unwrap();
    let mut kb = k.encode();
    kb[84] = 0xff; // cutoff high byte
    assert!(Kill::decode(&kb).is_err());
    assert!(Object::decode(b"imxyz").is_err());
}

#[test]
fn threshold_rule_for_every_witness_count() {
    let expect = [(0, 0, 0), (1, 1, 0), (2, 2, 2), (3, 2, 2), (4, 3, 3), (5, 3, 4), (6, 4, 4), (7, 4, 5)];
    for (n, tr, tv) in expect {
        let w = witnesses(n);
        assert_eq!((w.tr, w.tv), (tr, tv), "n = {n}");
        w.check().unwrap();
        // Every (tr, tv) the verifier accepts for this n, and nothing else.
        for a in 0..=8u8 {
            for b in 0..=8u8 {
                let ok = Witnesses { nodes: w.nodes.clone(), tr: a, tv: b }.check().is_ok();
                let n = usize::from(n);
                let (a, b) = (usize::from(a), usize::from(b));
                let want = if n == 0 { a == 0 && b == 0 } else { a == n / 2 + 1 && (b == 0 || ((2..=n).contains(&b) && a + b > n)) };
                assert_eq!(ok, want, "n {n} tr {a} tv {b}");
            }
        }
    }
}

/* Rotation */

#[test]
fn rotation_needs_the_committed_key_its_signatures_and_receipts() {
    let mut a = Agent::new(kp(1), kp(2), witnesses(3));
    let w = witnesses(3);
    let good = a.rotation(&kp(3), &kp(4), w.clone(), true, T0 + DAY);
    let check = |a: &Agent, e: &Event, receipts: &[u8]| {
        let mut log = a.log.clone();
        log.add(Object::Event(e.clone()));
        for &i in receipts {
            log.add(Object::Receipt(Receipt::sign(&node(i), RECEIPT, e, T0 + DAY)));
        }
        log.resolve(&a.head.aid, T0 + 2 * DAY).unwrap().sn
    };
    assert_eq!(check(&a, &good, &[0, 1]), 1);
    // Receipts below tr, from a non-witness, or one witness twice do not count.
    assert_eq!(check(&a, &good, &[0]), 0);
    assert_eq!(check(&a, &good, &[0, 5]), 0);
    let mut log = a.log.clone();
    log.add(Object::Event(good.clone()));
    log.add(Object::Receipt(Receipt::sign(&node(0), RECEIPT, &good, T0 + DAY)));
    log.add(Object::Receipt(Receipt::sign(&node(0), RECEIPT, &good, T0 + DAY + 1)));
    assert_eq!(log.resolve(&a.head.aid, T0 + 2 * DAY).unwrap().sn, 0);
    // A thief with only the current key: reveals some other key.
    let mut thief = a.rotation(&kp(3), &kp(4), w.clone(), true, T0 + DAY);
    if let Payload::Rotation { reveal, .. } = &mut thief.payload { *reveal = kp(66).spec(); }
    thief.sigs.clear();
    thief.sign(ROLE_KEY, &kp(3));
    thief.sign(ROLE_REVEAL, &kp(66));
    thief.sign(ROLE_PRIOR, &kp(1));
    assert_eq!(check(&a, &thief, &[0, 1, 2]), 0);
    // Missing R, missing K, P flagged but absent or by another key.
    for drop in [ROLE_REVEAL, ROLE_KEY, ROLE_PRIOR] {
        let mut e = good.clone();
        e.sigs.retain(|(r, _)| *r != drop);
        assert_eq!(check(&a, &e, &[0, 1, 2]), 0, "without role {drop}");
    }
    let mut e = good.clone();
    e.sign(ROLE_PRIOR, &kp(9));
    assert_eq!(check(&a, &e, &[0, 1, 2]), 0);
    // P present but not flagged: refused at parse time.
    let mut e = a.rotation(&kp(3), &kp(4), w.clone(), false, T0 + DAY);
    assert_eq!(check(&a, &e, &[0, 1]), 1, "an uncosigned rotation is valid");
    e.sigs.push((ROLE_PRIOR, kp(1).sign(SIG_TAG, &e.body())));
    assert!(Event::decode(&e.encode()).is_err());
    // The rotation key cannot become the signing key.
    let e = a.rotation(&kp(2), &kp(4), w.clone(), true, T0 + DAY);
    assert_eq!(check(&a, &e, &[0, 1, 2]), 0);
    // Rotation to an earlier key is refused (a killed key cannot come back).
    a.rotate(kp(3), kp(4), T0 + DAY);
    let back = a.rotation(&kp(1), &kp(5), w.clone(), true, T0 + 2 * DAY);
    assert_eq!(check(&a, &back, &[0, 1, 2]), 1);
}

#[test]
fn hybrid_commitments_need_hybrid_reveals_and_suites_never_decrease() {
    // Committed to a hybrid rotation key: revealing its Ed25519 half alone does not meet it.
    let next = hyb(2);
    let mut a = Agent::new(kp(1), next.clone(), witnesses(0));
    let as_ed = KeyPair::ed25519(next.seed().clone());
    assert_eq!(as_ed.spec().id(), next.spec().id());
    let s = a.state(T0);
    let mut e = Event::rotation(&s, &as_ed.spec(), &kp(3).spec(), commitment(&kp(4).spec()), witnesses(0), false, T0 + 1).unwrap();
    e.sign(ROLE_KEY, &kp(3));
    e.sign(ROLE_REVEAL, &as_ed);
    let mut l = a.log.clone();
    l.add(Object::Event(e));
    assert_eq!(l.resolve(&a.head.aid, T0 + 2).unwrap().sn, 0);
    // With the hybrid reveal: Ed25519 to hybrid works (n = 0: no receipts needed).
    a.rotate(hyb(3), kp(4), T0 + 10);
    assert_eq!(a.state(T0 + 11).key, hyb(3).spec());
    // Hybrid back to Ed25519 is refused, though the (Ed25519) reveal is fine.
    let down = a.rotation(&kp(5), &kp(6), witnesses(0), true, T0 + 20);
    let mut l = a.log.clone();
    l.add(Object::Event(down));
    assert_eq!(l.resolve(&a.head.aid, T0 + 30).unwrap().sn, 1);
    let up = a.rotation(&hyb(5), &kp(6), witnesses(0), true, T0 + 20);
    let mut l = a.log.clone();
    l.add(Object::Event(up));
    assert_eq!(l.resolve(&a.head.aid, T0 + 30).unwrap().key, hyb(5).spec());
}

#[test]
fn copies_of_one_event_merge_their_signatures() {
    let a = Agent::new(kp(1), kp(2), witnesses(0));
    let e = a.rotation(&kp(3), &kp(4), witnesses(0), true, T0 + 1);
    // The day-to-day host's copy (K, P), the standby's (R), and a damaged copy: in any order, the rotation stands.
    let mut kp_only = e.clone();
    kp_only.sigs.retain(|(r, _)| *r != ROLE_REVEAL);
    let mut r_only = e.clone();
    r_only.sigs.retain(|(r, _)| *r == ROLE_REVEAL);
    let mut damaged = e.clone();
    damaged.sigs[0].1[3] ^= 1;
    for order in [[0, 1, 2], [2, 1, 0], [1, 2, 0]] {
        let copies = [&kp_only, &r_only, &damaged];
        let mut l = a.log.clone();
        for i in order {
            l.add(Object::Event(copies[i].clone()));
        }
        assert_eq!(l.resolve(&a.head.aid, T0 + 2).unwrap().sn, 1);
    }
    // Copies with damaged signatures add nothing: whatever the order, one copy per distinct valid signature set.
    let mut l1 = a.log.clone();
    let mut l2 = a.log.clone();
    let copies: Vec<Event> = (0..8).map(|i| { let mut c = e.clone(); c.sigs[0].1[0] = i; c }).chain([e.clone()]).collect();
    for c in &copies { l1.add(Object::Event(c.clone())); }
    for c in copies.iter().rev() { l2.add(Object::Event(c.clone())); }
    assert_eq!(l1.resolve(&a.head.aid, T0 + 2).unwrap().digest, e.digest());
    assert_eq!(l2.resolve(&a.head.aid, T0 + 2).unwrap().digest, e.digest());
}

#[test]
fn copies_with_a_forged_prior_signature_cannot_push_out_the_real_one() {
    // A peer without any key takes a co-signed rotation and sends many copies with the P signature replaced or
    // dropped (sorting below the real one), before and after it, and before the event it follows is known.
    let a = Agent::new(kp(1), kp(2), witnesses(3));
    let e = a.rotation(&kp(3), &kp(4), witnesses(3), true, T0 + 1);
    let mut forged: Vec<Event> = (0..16u8).map(|i| {
        let mut c = e.clone();
        let p = c.sigs.iter_mut().find(|(r, _)| *r == ROLE_PRIOR).unwrap();
        p.1 = vec![i; p.1.len()];
        c
    }).collect();
    let mut stripped = e.clone();
    stripped.sigs.retain(|(r, _)| *r != ROLE_PRIOR);
    forged.push(stripped);
    for icp_first in [true, false] {
        let mut l = Log::default();
        if icp_first { l.add(Object::Event(a.head.clone())); }
        for c in &forged { l.add(Object::Event(c.clone())); }
        l.add(Object::Event(e.clone()));
        for c in &forged { l.add(Object::Event(c.clone())); }
        if !icp_first { l.add(Object::Event(a.head.clone())); }
        for i in 0..2 { l.add(Object::Receipt(Receipt::sign(&node(i), RECEIPT, &e, T0 + 2))); }
        let s = l.resolve(&a.head.aid, T0 + 3).unwrap();
        assert_eq!((s.sn, s.eras[0].until.map(|(_, h)| h)), (1, Some(Ended::CosignedRotation)), "icp first: {icp_first}");
        assert!(l.events[&e.digest()].len() <= 2, "forged copies are not kept");
    }
}

/* Forks, recovery and kills */

#[test]
fn after_a_fork_witnesses_can_see_past_it_to_the_agents_next_rotation() {
    // The agent's rotation at sn 1 is receipted; a thief who copied the spent rotation key signs another: frozen.
    // Past the receipted one (past_fork), the agent's rotation at sn 2, by a rotation key the thief never had, can be
    // receipted, and the log moves on.
    let mut a = Agent::new(kp(1), kp(2), witnesses(3));
    let w = witnesses(3);
    let thief = a.rotation(&kp(9), &kp(8), w.clone(), false, T0 + 1);
    a.rotate(kp(3), kp(4), T0 + 1);
    a.log.add(Object::Event(thief));
    let s = a.log.resolve(&a.head.aid, T0 + 2).unwrap();
    assert_eq!((s.sn, s.status), (0, Status::Frozen));
    let past = a.log.past_fork(&s).expect("one receipted rotation at the fork");
    assert_eq!((past.sn, past.key.clone()), (1, kp(3).spec()));
    let mut r2 = Event::rotation(&past, &kp(4).spec(), &kp(5).spec(), commitment(&kp(6).spec()), w.clone(), true, T0 + 3).unwrap();
    for (role, k) in [(ROLE_KEY, kp(5)), (ROLE_REVEAL, kp(4)), (ROLE_PRIOR, kp(3))] {
        r2.sign(role, &k);
    }
    a.log.add(Object::Event(r2.clone()));
    a.receipt(&r2, &[0, 1], T0 + 4);
    let s = a.log.resolve(&a.head.aid, T0 + 5).unwrap();
    assert_eq!((s.sn, s.status, s.key.clone()), (2, Status::Live, kp(5).spec()));
}

#[test]
fn rotation_key_duplicity_freezes_until_a_recovery() {
    let mut a = Agent::new(kp(1), kp(2), witnesses(3));
    let w = witnesses(3);
    let mine = a.rotation(&kp(3), &kp(4), w.clone(), true, T0 + DAY);
    let theirs = a.rotation(&kp(13), &kp(14), w.clone(), false, T0 + DAY + 5);
    a.log.add(Object::Event(mine.clone()));
    a.log.add(Object::Event(theirs.clone()));
    // Even with one of them receipted: frozen.
    a.receipt(&mine, &[0, 1], T0 + DAY + 10);
    let s = a.state(T0 + 2 * DAY);
    assert_eq!((s.sn, s.status, s.signing_key()), (0, Status::Frozen, None));
    // A vouched recovery that is not yet effective: still frozen, and says when.
    let rec = a.recovery(&kp(20), &kp(21), T0 + 2 * DAY);
    a.log.add(Object::Event(rec.clone()));
    a.vouch(&rec, &[0, 2], T0 + 2 * DAY + 10);
    let s = a.state(T0 + 3 * DAY);
    assert_eq!((s.status, s.pending_recovery), (Status::Frozen, Some(T0 + 2 * DAY + RECOVERY_WAIT_MS)));
    // Effective: the recovery is the event at sn 1, and the identity is live again.
    let s = a.state(T0 + 2 * DAY + RECOVERY_WAIT_MS);
    assert_eq!((s.sn, s.status, s.key.clone()), (1, Status::Live, kp(20).spec()));
    assert_eq!(s.eras[0].until, Some((T0 + 2 * DAY, Ended::Recovery)));
}

#[test]
fn duplicity_after_the_log_moved_on_keeps_the_receipted_branch() {
    let mut a = Agent::new(kp(1), kp(2), witnesses(3));
    let w = witnesses(3);
    let stale = a.rotation(&kp(13), &kp(14), w.clone(), false, T0 + DAY);
    let first = a.rotate(kp(3), kp(4), T0 + DAY);
    a.rotate(kp(5), kp(6), T0 + 2 * DAY);
    // A stolen, spent rotation seed signs another rotation at sn 1 later: kept as evidence, the log stands.
    a.log.add(Object::Event(stale.clone()));
    let s = a.state(T0 + 3 * DAY);
    assert_eq!((s.sn, s.status, s.key.clone()), (2, Status::Live, kp(5).spec()));
    assert_eq!(s.eras[1].digest, first.digest());
    // If the stale one were receipted too, nothing settles it: frozen at sn 0.
    a.receipt(&stale, &[0, 1], T0 + 3 * DAY);
    assert_eq!(a.state(T0 + 3 * DAY).status, Status::Frozen);
}

#[test]
fn two_vouched_recoveries_mark_the_identity_dead() {
    let mut a = Agent::new(kp(1), kp(2), witnesses(3));
    let r1 = a.recovery(&kp(20), &kp(21), T0 + DAY);
    let r2 = a.recovery(&kp(30), &kp(31), T0 + DAY + 1);
    a.log.add(Object::Event(r1.clone()));
    a.log.add(Object::Event(r2.clone()));
    a.vouch(&r1, &[0, 1], T0 + DAY);
    assert_eq!(a.state(T0 + 5 * DAY).key, kp(20).spec());
    a.vouch(&r2, &[1, 2], T0 + DAY);
    let s = a.state(T0 + 5 * DAY);
    assert_eq!((s.sn, s.status, s.signing_key()), (0, Status::Dead, None));
    // Recovery is off below 2 witnesses, and a recovery that takes effect early is invalid.
    let mut b = Agent::new(kp(1), kp(2), witnesses(1));
    let r = b.recovery(&kp(20), &kp(21), T0);
    b.log.add(Object::Event(r.clone()));
    b.vouch(&r, &[0], T0);
    assert_eq!(b.state(T0 + 5 * DAY).sn, 0);
    let mut c = Agent::new(kp(1), kp(2), witnesses(3));
    let mut r = c.recovery(&kp(20), &kp(21), T0);
    if let Payload::Recovery { eff, .. } = &mut r.payload { *eff -= 1; }
    r.sigs.clear();
    r.sign(ROLE_KEY, &kp(20));
    c.log.add(Object::Event(r.clone()));
    c.vouch(&r, &[0, 1, 2], T0);
    assert_eq!(c.state(T0 + 5 * DAY).sn, 0);
}

#[test]
fn rotation_against_recovery_goes_by_receipt_times() {
    let w = witnesses(3);
    let setup = || {
        let mut a = Agent::new(kp(1), kp(2), w.clone());
        let rec = a.recovery(&kp(20), &kp(21), T0);
        a.log.add(Object::Event(rec.clone()));
        a.vouch(&rec, &[0, 1], T0 + 10);
        let rot = a.rotation(&kp(3), &kp(4), w.clone(), false, T0 + DAY);
        a.log.add(Object::Event(rot.clone()));
        (a, rot)
    };
    let eff = T0 + RECOVERY_WAIT_MS;
    // The agent found its rotation key in the window: receipted before eff, the rotation wins.
    let (mut a, rot) = setup();
    a.receipt(&rot, &[1, 2], T0 + DAY + 10);
    assert_eq!(a.state(eff + DAY).key, kp(3).spec());
    // Receipts after eff (someone found a lost rotation key after the recovery): the recovery wins.
    let (mut a, rot) = setup();
    a.receipt(&rot, &[1, 2], eff + 10);
    assert_eq!(a.state(eff + DAY).key, kp(20).spec());
    // One receipt before, one after: not tr before eff, the recovery wins.
    let (mut a, rot) = setup();
    a.receipt(&rot, &[1], eff - 10);
    a.receipt(&rot, &[2], eff + 10);
    assert_eq!(a.state(eff + DAY).key, kp(20).spec());
    // A witness's later, backdated receipt does not move its earliest one... but its earliest is what counts.
    let (mut a, rot) = setup();
    a.receipt(&rot, &[1, 2], eff + 10);
    a.receipt(&rot, &[1, 2], eff - 10);
    assert_eq!(a.state(eff + DAY).key, kp(3).spec(), "witness-signed times are taken as given");
}

#[test]
fn kills_take_the_earliest_cutoff_and_leave_the_rotation_key_working() {
    let mut a = Agent::new(kp(1), kp(2), witnesses(0));
    let icp = a.head.clone();
    for cutoff in [T0 + 500, T0 + 100, T0 + 300] {
        a.log.add(Object::Kill(Kill::sign(&kp(1), &icp, T0 + 1000, cutoff).unwrap()));
    }
    // A kill by another key, or for another event, changes nothing.
    let mut forged = Kill::sign(&kp(1), &icp, T0 + 1000, T0 + 50).unwrap();
    forged.sig = kp(9).sign(KILL_TAG, &forged.signed_part());
    a.log.add(Object::Kill(forged));
    let s = a.state(T0 + 2000);
    assert_eq!(s.eras[0].killed, Some(T0 + 100));
    assert_eq!((s.status, s.signing_key()), (Status::Live, None), "live but keyless");
    let k = kp(1).spec().id();
    assert_eq!(s.key_use(&k, T0 + 99), KeyUse::Current);
    assert_eq!(s.key_use(&k, T0 + 100), KeyUse::No);
    assert_eq!(s.key_use(&kp(7).spec().id(), T0), KeyUse::No);
    // The rotation key still rotates; the old key's mail before the cutoff is still its own.
    a.rotate(kp(3), kp(4), T0 + 3000);
    let s = a.state(T0 + 4000);
    assert_eq!(s.signing_key(), Some(&kp(3).spec()));
    assert_eq!(s.key_use(&k, T0 + 50), KeyUse::Earlier(Ended::CosignedRotation));
    assert_eq!(s.key_use(&k, T0 + 200), KeyUse::No);
    assert_eq!(s.key_use(&kp(3).spec().id(), T0 + 3500), KeyUse::Current);
    assert_eq!(s.key_use(&kp(3).spec().id(), T0 + 1000 - 400_000), KeyUse::No, "a later key does not sign the past");
}

/* Order independence */

/// A small deterministic generator (xorshift), so a failing case replays.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    fn shuffle<T>(&mut self, v: &mut [T]) {
        for i in (1..v.len()).rev() {
            v.swap(i, self.below(i as u64 + 1) as usize);
        }
    }
}

/// Generated sets of events, receipts, vouches and kills (forks, rotation and recovery races, double recoveries):
/// every order gives the same state.
#[test]
fn resolution_is_order_independent() {
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let mut statuses = BTreeSet::new();
    for case in 0..60 {
        let n = rng.below(5) as u8;
        let w = witnesses(n);
        let mut a = Agent::new(kp(1), kp(2), w.clone());
        let mut objects = a.log.objects();
        let some = |rng: &mut Rng| -> Vec<u8> { (0..n).filter(|_| rng.below(2) == 0).collect() };
        let add = |a: &mut Agent, objects: &mut Vec<Object>, o: Object| {
            a.log.add(o.clone());
            objects.push(o);
        };
        let rot = a.rotation(&kp(3), &kp(4), w.clone(), rng.below(2) == 0, T0 + DAY);
        add(&mut a, &mut objects, Object::Event(rot.clone()));
        for i in some(&mut rng) {
            add(&mut a, &mut objects, Object::Receipt(Receipt::sign(&node(i), RECEIPT, &rot, T0 + DAY + rng.below(4 * DAY))));
        }
        if rng.below(3) == 0 {
            let fork = a.rotation(&kp(13), &kp(14), w.clone(), false, T0 + DAY + 7);
            add(&mut a, &mut objects, Object::Event(fork.clone()));
            for i in some(&mut rng) {
                add(&mut a, &mut objects, Object::Receipt(Receipt::sign(&node(i), RECEIPT, &fork, T0 + 2 * DAY)));
            }
        }
        for r in 0..rng.below(3) {
            let rec = a.recovery(&kp(20 + r as u8), &kp(30 + r as u8), T0 + rng.below(2 * DAY));
            add(&mut a, &mut objects, Object::Event(rec.clone()));
            for i in some(&mut rng) {
                add(&mut a, &mut objects, Object::Receipt(Receipt::sign(&node(i), VOUCH, &rec, T0 + DAY)));
            }
        }
        if rng.below(2) == 0 {
            // The step after the first rotation, from the state where it stands.
            let mut b = Agent::new(kp(1), kp(2), w.clone());
            b.log.add(Object::Event(rot.clone()));
            for i in 0..w.tr { b.log.add(Object::Receipt(Receipt::sign(&node(i), RECEIPT, &rot, T0 + DAY))); }
            b.cur = kp(3);
            b.next = kp(4);
            let rot2 = b.rotation(&kp(5), &kp(6), w.clone(), true, T0 + 3 * DAY);
            add(&mut a, &mut objects, Object::Event(rot2.clone()));
            for i in some(&mut rng) {
                add(&mut a, &mut objects, Object::Receipt(Receipt::sign(&node(i), RECEIPT, &rot2, T0 + 3 * DAY)));
            }
        }
        if rng.below(2) == 0 {
            let k = Kill::sign(&kp(1), &a.head, T0 + DAY, T0 + rng.below(DAY)).unwrap();
            add(&mut a, &mut objects, Object::Kill(k));
        }
        let now = T0 + rng.below(8 * DAY);
        let want = a.log.resolve(&a.head.aid, now).unwrap();
        statuses.insert(format!("{:?}/{}", want.status, want.sn));
        for _ in 0..6 {
            rng.shuffle(&mut objects);
            let got = Log::from_objects(objects.iter().cloned()).resolve(&a.head.aid, now).unwrap();
            assert_eq!(got, want, "case {case}");
        }
    }
    // The generator reaches forks, recoveries and the dead state, not only plain rotations.
    assert!(statuses.len() >= 4, "{statuses:?}");
}

/* Scope: one network */

#[test]
fn one_key_on_two_networks_makes_two_logs() {
    let a = Agent::on([1; 32], kp(1), kp(2), witnesses(3));
    let b = Agent::on([2; 32], kp(1), kp(2), witnesses(3));
    assert_ne!(a.head.aid, b.head.aid);
    assert_eq!((a.state(T0).net, b.state(T0).net), ([1; 32], [2; 32]));
}

#[test]
fn an_event_with_another_network_than_its_inception_is_not_a_candidate() {
    let mut a = Agent::new(kp(1), kp(2), witnesses(3));
    let mut e = a.rotation(&kp(3), &kp(4), witnesses(3), true, T0 + DAY);
    e.net = [9; 32];
    e.sigs.clear();
    for (role, k) in [(ROLE_KEY, kp(3)), (ROLE_REVEAL, kp(2)), (ROLE_PRIOR, kp(1))] {
        e.sign(role, &k);
    }
    a.log.add(Object::Event(e.clone()));
    a.receipt(&e, &[0, 1, 2], T0 + DAY + 1);
    assert_eq!(a.state(T0 + 2 * DAY).sn, 0, "a rotation for another network does not move the log");
}

#[test]
fn a_rotation_made_for_another_network_does_not_freeze_this_one() {
    // The same keys incepted on networks A and B (an operator reusing the key), and the same rotation key spent on
    // each: two logs, so A's node holding B's rotation beside A's sees no duplicity.
    let mut a = Agent::on([1; 32], kp(1), kp(2), witnesses(3));
    let mut b = Agent::on([2; 32], kp(1), kp(2), witnesses(3));
    let rb = b.rotate(kp(5), kp(6), T0 + DAY);
    let ra = a.rotate(kp(3), kp(4), T0 + DAY);
    a.log.add(Object::Event(rb.clone()));
    for o in b.log.objects() {
        a.log.add(o);
    }
    let s = a.state(T0 + 2 * DAY);
    assert_eq!((s.sn, s.status, s.digest), (1, Status::Live, ra.digest()));
}
