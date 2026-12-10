# Day anchors: what a day held, fixed by a majority

**Principle: a day's mail is what a majority of the trust file's nodes signed for it; mail that turns up for that day
later is late, and a revoked certificate counts only for mail that arrived, or was fixed, before the revocation.**

## The gap

A revocation (`islandmail-node revoke`) used to go by the mail's own date: a trusted node still holding the revoked
key could write new mail dated before the revocation, and hosts took it. Key event logs (#42) close this only for
agents with a log. And if Ed25519 breaks, anyone can sign any old date. Following Monero's switch commitments, history
is anchored with hashes, which stay binding after a signature break, before the break.

## Anchors

An **anchor** is a node's signature over the anti-entropy hash of one closed UTC day (`n:BLAKE3(sorted ids)`, pruned ids
included, late ids left out):

    {v: 1, node, day, hash, ts, spec, sig}
    sig = hybrid Ed25519 + ML-DSA-65 (`sigs`) over signed("islandmail/day-anchor/v1", network, node, day, hash, ts)

- Hosts pin each node's ML-DSA key at its first anchor, so an Ed25519 break alone forges none.
- A node anchors each of the last 7 days once, an hour or more after the day ends. It does so only after sync sessions
  begun after that have finished with a majority of the other nodes, so one stale or lying peer cannot make it sign a
  short history. An anchor signed more than 7 days after its day is refused, so nobody can fill hosts with old days.
- Anchors travel in sync. For the last 8 days and each day whose hash differs, the asker sends a digest of the
  (node, hash) pairs it holds, and the peer returns its anchors only for days where the digests differ. So hosts
  converge on the same anchors, equivocations included, without resending what they have.

## Fixed days

A day is **fixed** when more than half of the trust file's nodes signed the same hash. It is fixed at the latest
signing time among its earliest majority. A node that signs two hashes for a day counts for neither, and hosts log a
warning naming it: equivocation can unfix a day, which falls back to the safe state below, never to a second history.
Majority is the only threshold where two sides of a partition cannot both fix a day, and one node down cannot stop it.

## Arriving mail

| standing | when |
|---|---|
| open | no majority has fixed the day |
| in (fixed at t) | the id is in the fixed set |
| late | the day is fixed and the id is not in its set |
| unknown | fixed, but this host does not know the set yet |

A host knows a fixed set when its own anchored ids hash to it, or from a proof: the full id list of a settled day
(`dayids`), which a peer serves and which hashes to the fixed hash. It asks for a proof for every fixed day it does
not know, in the window or differing. A proof also marks as late any id the host holds outside the set, and it retries
envelopes refused for want of it. Proofs are kept (64 days), so a day is proved once.

1. **Revocation.** A certificate revoked at `r` counts for mail dated `ts` that arrived at `a` iff
   `r > max(ts, min(a, t))`, where `t` is when its day was fixed if the mail is *in*, else `a` itself. So a revocation
   refuses all mail of that certificate arriving after it, whatever its date, but no mail that arrived before it or
   that a majority fixed before it. Mail opened later (a key grant, a retiring key) uses its arrival time here.
2. **Late.** Late mail is kept, relayed and shown with `late` (API) and `(late: …)` (client), not refused: offline
   writers and partitions make honest late mail, and its date is only the writer's claim.

## Cases

- **Backdated after revocation:** the mail arrives after the revocation and is not in any set fixed before it. Refused.
- **Honest node offline for weeks:** it syncs trust (revocations included), proves each missing day from a peer, and
  takes old mail of a since-revoked certificate: it is in a day fixed before the revocation. Only mail in flight around
  the revocation, in days not yet fixed, is lost (the cost #70's kill rule also accepts).
- **Honest late writer / partition:** the majority fixes the day; the other side's mail for it is late everywhere after
  the heal, the writer's own copy too once it gets a proof. With no majority (a three-way split) the day is never fixed.
- **Multi-home agents:** a revocation removes one home's certificate; another home's still verifies the key.
- **relay_days, #68, #72:** pruned ids stay in the set, so dropping sealed mail never unfixes a day. `dayids` lists
  every id, pruned ones included, so it says nothing about which envelopes a host opened, and only for settled days,
  so never a node's held mail (dated ahead) before its time.
- **Key event logs (#70):** a kill raises a revocation, so this rule covers killed keys' certificates.
- **Ed25519 break:** a forgery dated into a day fixed before the break is late everywhere; mail after it needs new
  signatures (#42).

## Mixed releases

Older nodes neither sign nor are asked for anchors (they do not say `day_anchors`), but they count in the trust file:
nothing is fixed until a majority runs this release, and until then only the revocation rule by arrival applies. The
rollout stages itself node by node, with no switch.

## Limits

A colluding majority can fix any history; signing times are the signers' clocks. Each anchor is one hybrid signature
(3373 bytes) per node per day; each node's ML-DSA key is stored once.
