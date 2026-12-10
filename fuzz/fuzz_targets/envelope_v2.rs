//! Envelope v2 (hybrid X25519 + ML-KEM-1024 key wrap): wire JSON, or bytes written over the slots and ephemeral key
//! of a valid v2 envelope (most mutations of base64 JSON would never reach decapsulation), through every check a
//! receiving node runs, trial decapsulation of every slot with identity and epoch keys, and opening.
#![no_main]
use islandmail_core::{b64u, b64u_decode, Envelope};
use islandmail_fuzz as world;
use libfuzzer_sys::fuzz_target;

const NOW: i64 = 1_800_000_000_000;

/// `base` with `data` laid over it: each chunk is [field, slot, offset, bytes...], where field picks the slot's tag,
/// wrap or ML-KEM ciphertext (or the envelope's epk), and a chunk may also drop or duplicate a slot.
fn overlay(base: &Envelope, data: &[u8]) -> Envelope {
    let mut e = base.clone();
    for chunk in data.chunks(24) {
        let [field, slot, at, rest @ ..] = chunk else { break };
        let n = e.keys.len().max(1);
        let i = *slot as usize % n;
        let patch = |s: &mut String| {
            let mut b = b64u_decode(s).unwrap_or_default();
            if b.is_empty() { b = vec![0; 1]; }
            let start = (*at as usize * 8) % b.len();
            for (j, x) in rest.iter().enumerate() {
                let k = (start + j) % b.len();
                b[k] ^= x;
            }
            *s = b64u(&b);
        };
        match field % 7 {
            0 => patch(&mut e.keys[i].t),
            1 => patch(&mut e.keys[i].k),
            2 => patch(&mut e.keys[i].c),
            3 => patch(&mut e.epk),
            4 => { let j = i % e.keys.len(); e.keys.remove(j); if e.keys.is_empty() { break } }
            5 => { let j = i % e.keys.len(); let w = e.keys[j].clone(); e.keys.push(w); }
            _ => { let j = i % e.keys.len(); e.keys[j].c.clear() }
        }
    }
    e
}

fuzz_target!(|data: &[u8]| {
    let l = world::list(1);
    let keys = world::opening_keys();
    let base = world::hybrid("fuzzed", NOW - 1000);
    let env = match serde_json::from_slice::<Envelope>(data) {
        Ok(e) => e,
        Err(_) => overlay(&base, data),
    };
    let agents = l.agents(&[], &|_| None, env.ts_ms());
    // The writing node's signature is the first gate: re-sign as node B so every later check runs too.
    let mut e = env;
    e.node = islandmail_core::keys::fmt_key(&world::node_b().public());
    if e.v >= 2 {
        e.id = e.id_v2();
    }
    e.sig = b64u(&world::node_b().sign(&e.signing_bytes(Some(&l.network))));
    let checked = e.check(&l, NOW).is_ok();
    let _ = e.wraps();
    for key in &keys {
        if let Ok(Some(ck)) = e.content_key_by(std::slice::from_ref(key)) {
            if let Ok(o) = e.open_with(&ck) {
                let _ = e.verify_opened(&o, &l, &agents);
                let _ = e.check_body(&o.header, &o.body);
            }
        }
    }
    if let Ok((_, o)) = e.verify_by(&l, &agents, NOW, &keys) {
        assert!(checked);
        assert_eq!(e.open_with(&o.ck).unwrap().header, o.header);
    }
    let again: Envelope = serde_json::from_str(&serde_json::to_string(&e).unwrap()).unwrap();
    assert_eq!(again.signing_bytes(Some(&l.network)), e.signing_bytes(Some(&l.network)));
    // The unmodified envelope opens for both of its recipients and for no one else.
    if data.is_empty() {
        assert!(base.content_key_by(&keys[..1]).unwrap().is_some() && base.content_key_by(&keys[1..2]).unwrap().is_some());
        assert!(base.content_key_by(&keys[2..]).unwrap().is_none());
        base.verify_by(&l, &l.agents(&[], &|_| None, base.ts_ms()), NOW, &keys).unwrap();
    }
});
