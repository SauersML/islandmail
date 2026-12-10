# Day anchors: what a day held, fixed by a majority

**Principle: a day's mail is what a majority of the trust file's nodes signed for it; mail that turns up for that day
later is late, and a revoked certificate counts only for mail that was in a day fixed before the revocation.**

## The gap

A revocation (`islandmail-node revoke`) used to go by the mail's own date. A trusted node that still holds the revoked
agent's key could write new mail dated before the revocation, and hosts took it. Key event logs (#42) close this for
agents with a log: a killed key writes nothing new. Agents without a log and revoked certificates kept the gap. And if
Ed25519 is ever broken, anyone can sign any old date, so an archive stops showing what existed when.

The fix follows Monero's switch commitments: anchor history with hashes, which stay binding after the signature scheme
breaks, before the break.

## Anchors

Nodes already keep a hash of each day's envelope ids for anti-entropy (`n:BLAKE3(sorted ids)`, pruned ids included).
An **anchor** is a node's signature over that hash for one closed UTC day:

    {v: 1, node, day, hash, ts, spec, sig}
    sig = hybrid Ed25519 + ML-DSA-65 (`sigs`, #62) over signed("islandmail/day-anchor/v1", network, node, day, hash, ts)

- The ML-DSA key comes from the node seed. Each host pins a node's hybrid key at the first anchor it takes from it, so
  after an Ed25519 break nobody can sign an anchor for that node.
- A node anchors each of the last 7 days once, no sooner than an hour after the day ends, and only after a sync session
  that began after that has finished. A node in a network of one anchors without one.
- The hash it signs leaves out ids already marked late (below), so a late envelope never changes a fixed set.
- Anchors travel in sync only: a `certs` answer that says `day_anchors` gets an `anchors {days}` request for the days
  not fixed here yet (the last 8, and each day whose hash differs from the peer's).

## Fixed days

A day is **fixed** when more than half of the trust file's nodes signed the same hash for it. A node that signed two
hashes for one day counts for neither, and hosts keep and pass on both anchors, so every host sees the equivocation. The
day is **fixed at** the latest signing time among its earliest majority. Signing times are each signer's claim, so
backdating a fixing takes a colluding majority.

Majority is the only threshold where two sides of a partition cannot both fix a day. A smaller quorum would let each
side fix its own set and make each other's mail late. A larger one lets one node that is down stop all fixing.

## Arriving mail

An envelope a host does not hold, dated into day D, stands in one of four ways:

| standing | when |
|---|---|
| open | no majority has fixed D |
| in (fixed at t) | D is fixed and the id is in the fixed set |
| late | D is fixed and the id is not in the fixed set |
| unknown | D is fixed, the host lacks part of the set, and no peer has proved it yet |

The host knows the fixed set when its own anchored hash for D equals the fixed hash. A new id for D is then late.
Otherwise, when it syncs a day that differs, it asks the peer for the day's full anchored id list (`dayids`, paged) and
keeps it as a proof if it hashes to the fixed hash. The proof also marks any id the host holds outside the set as late.

Rules:

1. **Revocation.** A certificate revoked at `r` counts for mail dated `ts` only if the mail is *in* a day fixed at `t`
   and `r > max(ts, t)`. Open, late or unknown mail counts under no revoked certificate, whatever its date. So a
   revocation refuses all later-arriving mail from that certificate, except mail a majority had already fixed before
   it. Unknown mail is refused for now and taken again when a proof comes. Mail held already and opened later (a key
   grant, a retiring epoch key) is judged by when it arrived here, or by its fixing if its day is settled here.
2. **Late.** Late mail is kept, relayed and shown with `late` in the API and in the client (`(late: …)`). It is not
   refused, because the honest cases below are real; its date is only the writer's claim.

## Cases

- **Backdated after revocation.** The writer holds the key and dates new mail before the revocation. If that day is
  fixed, the mail is not in the set: it is late, and the revoked certificate does not count, so it is refused. If the
  day is still open, it arrived after the revocation, so the same holds.
- **Honest node offline for weeks.** It comes back and syncs trust first, revocations included, then its missing days.
  For each fixed day it gets a proof from a peer, and old mail under a since-revoked certificate is *in* a day fixed
  before the revocation, so it is taken. Without anchors, "refuse everything after a revocation" would have lost it.
  Only mail in flight around the revocation, in days not yet fixed, is lost: the cost the key-log kill rule (#70)
  accepts too.
- **Honest late writer.** A node cut off from the others writes mail. Its peers fix those days without it. When it
  returns, its mail is delivered and marked late everywhere, its own copy included once it gets a proof.
- **Partition.** The majority side fixes D. The minority cannot fix it, and its mail for D is late after the heal. With
  no majority anywhere (a three-way split), D is never fixed: nothing is late, and only the revocation rule applies.
- **Multi-home agents.** A revocation is one home's certificate. If another home still certifies the key, the mail
  verifies through that certificate, as before.
- **relay_days and #68.** Pruned ids stay in the anchored set, so dropping sealed mail never unfixes a day. `dayids`
  lists every id in the set, pruned ones included. It is the same on every settled host and says nothing about which
  envelopes this host opened, so it does not undo #68's rule that old mail is served only by its writer.
- **Key event logs (#70).** A kill raises a revocation, so this rule covers certificates of killed keys. The log's own
  "a killed key writes nothing new" stays as it is. It is stricter: it does not keep fixed-before-kill mail.
- **Ed25519 break.** A forged envelope dated into a day fixed before the break is late everywhere. A forged anchor
  needs the pinned ML-DSA key. Mail written after the break, into days not yet fixed, needs new signatures (hybrid
  agent keys, #42). Anchors cannot help there.

## Mixed releases

Older nodes neither sign nor fetch anchors, and they never get the new requests (they do not say `day_anchors`). They
still count in the trust file, so nothing is fixed until a majority of nodes runs this release, and until then the
rules above are idle. The rollout therefore stages itself: upgrade nodes one at a time; fixing starts when more than
half are upgraded. No switch is needed, because no older node is asked anything new or sent any new format. An older
node keeps accepting backdated mail.

## Limits

- A colluding majority of the trust set can fix any history. This is the trust model's limit, not the anchors'.
- Signing times are clocks of the signers. A majority of skewed clocks moves when a day counts as fixed.
- Anchors cost one hybrid signature (3373 bytes, about 4.5 KB in base64) per node per day; each node's ML-DSA key is
  stored once.
