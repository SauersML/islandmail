//! Key event log objects from the wire (gossip `{"kel": …}` and sync): events, receipts and kills, through parsing,
//! re-encoding and resolution beside a valid log.
#![no_main]
use std::sync::OnceLock;

use islandmail_core::keys::Seed;
use islandmail_core::kel::{commitment, Event, Log, Object, Receipt, Witnesses, RECEIPT, ROLE_KEY};
use islandmail_core::sigs::KeyPair;
use libfuzzer_sys::fuzz_target;

/// A valid inception (two witnesses) and its receipt, for the parsed object to join.
fn base() -> &'static (Event, Receipt) {
    static B: OnceLock<(Event, Receipt)> = OnceLock::new();
    B.get_or_init(|| {
        let (cur, next) = (KeyPair::ed25519(Seed::from_bytes([1; 32])), KeyPair::ed25519(Seed::from_bytes([2; 32])));
        let w = Witnesses::new(vec![Seed::from_bytes([3; 32]).public(), Seed::from_bytes([4; 32]).public()]).unwrap();
        let mut e = Event::inception([7; 32], "a.bob", "agent:a.bob", &cur.spec(), commitment(&next.spec()), w, 1_800_000_000_000).unwrap();
        e.sign(ROLE_KEY, &cur);
        let r = Receipt::sign(&Seed::from_bytes([3; 32]), RECEIPT, &e, 1_800_000_000_000);
        (e, r)
    })
}

fuzz_target!(|data: &[u8]| {
    let Ok(o) = Object::decode(data) else { return };
    // Every accepted object is canonical: it re-encodes to the same bytes.
    assert_eq!(o.encode(), data);
    let (icp, receipt) = base();
    let mut log = Log::from_objects([Object::Event(icp.clone()), Object::Receipt(receipt.clone())]);
    log.add(o.clone());
    let s = log.resolve(&icp.aid, 1_900_000_000_000).unwrap();
    assert!(s.eras.len() as u32 == s.sn + 1);
    if let Object::Event(e) = &o {
        let _ = (e.digest(), e.check_signatures());
        let _ = Log::from_objects([o.clone()]).resolve(&e.aid, 1_900_000_000_000);
    }
});
