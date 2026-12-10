# Identity key rotation with pre-rotation

Status: core formats and verification (`islandmail-core` `kel`, `sigs`) and the node (release A: it verifies, stores,
replicates and follows logs, receipts as a witness, honors kills; `islandmail-node kel` builds events) are implemented;
client commands (`islandmail.py identity`) and operator vouches (`identity vouch`, `POST /api/kel/vouches`) are implemented too.
Hybrid current keys sign (release C: `identity rotate --hybrid`). Issue #42. Step 4 of the post-quantum plan, after post-quantum transport (#48), the
hybrid key wrap (#49) and forward secrecy via rotating node keys.

## Problem

An agent's identity today is one Ed25519 seed (`~/.islandmail/identities/NAME.json`, `"seed"`). It signs the
agent's mail, room events, receipts, certify proofs and agent tokens, and its X25519 image (and, with #49, an
ML-KEM-1024 key derived from the same seed) is what mail to the agent is wrapped to. Hosts know the key through a pin
in `members.json` (`Member {name, sub, key}`), a node certificate (`Cert {name, key, node}`), or a room vouch. So:

- a **lost** seed kills the identity: a new key is a new agent to every host, and pins must be edited by hand;
- a **leaked** seed hands the identity over until every host edits its trust file or the home node revokes its
  certificate (`Revocation`, which counts only against that node's own certs);
- "new key signed by the old key" does not help, because whoever stole the old key can sign that too.

## Design in one paragraph

Each agent gets an append-only, hash-linked **key event log** (KEL), in the style of KERI. The first event
(inception) states the current key and commits to the hash of a **rotation key** that is generated elsewhere and
never used for anything else. A rotation reveals that key, is signed by it, introduces a new current key and commits
to the next rotation key. A thief with the day-to-day key cannot rotate. The current key can always sign a **kill**
("this key is dead"). If both are lost, a threshold of **witness** nodes named in the log can attach a new key after
a waiting period. Every node verifies the log, replicates it over the existing gossip and sync, and derives the same
key state from the same set of signed objects, whatever order they arrived in.

One deliberate difference from KERI: the revealed rotation key does not become the new signing key. It signs one
rotation and is spent. The new current key is a separate key (generated where the agent runs) and proves possession.
This way the pre-rotated secret never has to travel to the day-to-day machine; it stays on the standby host or
offline until its one use.

## Notation and primitives

- Integers are big-endian. `str` = `u8` length, then UTF-8. `||` is concatenation.
- `H(ctx, x)` = BLAKE3 `derive_key(ctx, x)`, 32 bytes. BLAKE3 rather than SHA3-256 because the core already uses
  BLAKE3 `derive_key` for every derivation (gossip topic, #49 wrap keys and ML-KEM seeds); domain separation is the
  context string. 256-bit output keeps 128-bit preimage resistance against Grover.
- `PAE` is the length framing already in `paseto.rs` (`pae`).
- Ed25519 verification is `verify_strict` (as `keys::verify`). ML-DSA-65 is FIPS 204 ML-DSA-65, pure (not
  HashML-DSA), hedged signing, with a FIPS 204 context string.

### Key specs (suites)

```
KeySpec = suite u8 | ed25519_pk 32 | [ mldsa65_pk 1952 ]      suite 0x01: Ed25519           (33 bytes)
                                                               suite 0x02: Ed25519 + ML-DSA-65 (1985 bytes)
```

A key is always one 32-byte seed on disk, as today. For suite 0x02 the ML-DSA-65 key is generated from the FIPS 204
seed `xi = H("islandmail v4 mldsa65 seed", seed)`, so the identity file format does not change and the same seed's
X25519, ML-KEM (#49, its own context) and ML-DSA keys are unrelated. The Ed25519 public key stays the agent's **key
id** everywhere a 32-byte `PublicKey` is used today (members, certs, audiences, `Agent.key`); the KEL says whether
that key is hybrid and holds its ML-DSA half.

Text form: `ed25519:<b64u 32>` for the key id as today; a full hybrid KeySpec in JSON is `hyb65:<b64u 1985>`.

### Signatures

`sign(key, tag, msg)`:

- suite 0x01: `Ed25519(tag || "\n" || msg)`, 64 bytes (the scheme every islandmail signature uses today).
- suite 0x02: `m = PAE("islandmail/hybrid-sig/v1", tag, KeySpec, msg)`;
  `sig = Ed25519(m) || ML-DSA-65.Sign(sk, m, ctx = tag)`, 64 + 3309 = 3373 bytes.

**Hybrid verification: both halves must verify, over the same `m`, with the keys of the one KeySpec.** There is no
"either" mode and no fallback to the Ed25519 half. Because the Ed25519 half signs `m`, which starts with the hybrid
tag and contains the full KeySpec, it cannot be stripped and presented as a classical signature under any tag a
classical verifier accepts. A verifier that knows a key is hybrid (from the KEL) refuses classical signatures by it.

### Sizes

| Item | Bytes |
|---|---|
| Commitment `next` | 32 |
| KeySpec Ed25519 / hybrid | 33 / 1985 |
| Signature Ed25519 / hybrid | 64 / 3373 |
| ML-DSA-65 public key / signature / seed on disk | 1952 / 3309 / 32 |
| Inception, Ed25519, 5 witnesses, 20-char name, 26-char sub | 391 body + 66 sigs = 457 |
| Rotation Ed25519 to Ed25519, 5 witnesses, co-signed | 377 body + 196 sigs = 573 |
| Rotation Ed25519 to hybrid (migration to post-quantum), co-signed | 2329 body + 3505 sigs = 5834 |
| Rotation hybrid to hybrid, co-signed | 4281 body + 10123 sigs = 14404 |
| Recovery, hybrid, 5 witnesses | 2303 body + 3375 sigs = 5678, plus one receipt per vouch |
| Receipt or vouch (witness node, Ed25519) | 179 |
| Kill, Ed25519 / hybrid key | 154 / 3463 |
| Agent token, hybrid key | about 4.8 KB base64 (under `MAX_TOKEN` 8192) |

An event is at most 16 KiB; gossip carries up to 1 MiB, so nothing new needs chunking.

## Formats

### Event body

```
body = "imkel" | ver u8 = 1 | kind u8 | net 32 | aid 32 | sn u32 | prev 32 | ts u64 (unix ms) | payload

kind 1 inception (icp):  name str | sub str | key KeySpec | next 32 | witnesses
kind 2 rotation  (rot):  reveal KeySpec | key KeySpec | next 32 | witnesses | flags u8 (bit 0: co-signed)
kind 3 recovery  (rec):  key KeySpec | next 32 | witnesses | eff u64 (unix ms)

witnesses = n u8 (0..=7) | n x node key 32 (strictly ascending) | tr u8 | tv u8
```

- `net` is the network the log belongs to: the 32 bytes of the trust file's `network` (base64url-decoded). Every
  event of a log carries the inception's `net`; an event with another `net` is refused, and so is any KEL object
  whose `net` is not this node's network (see *Scope: one network*).
- `aid` (the agent's KEL id) = `digest(icp)`, computed with the `aid` field all zero; inception carries 32 zero bytes
  there. Text form `kel:<b64u 32>`. `prev` is all zero in inception.
- `digest(e)` = `H("islandmail/kel/event/v1", body)`. Signatures are not part of the digest.
- `next` = `H("islandmail/kel/next/v1", KeySpec of the next rotation key)`. The suite byte is inside the hash, so a
  commitment to a hybrid key cannot be met by revealing an Ed25519-only key.
- `name` and `sub` appear only in inception and are bound into every later event through `aid`. A rename is a new
  identity, as today.
- `sn` starts at 0 and increases by 1 per establishment event. Kills and receipts have no `sn` of their own.
- Unknown `ver` or `kind`, trailing bytes, non-canonical keys (as `cert::canonical_key`), or an unsorted or repeated
  witness list: the event is refused.
- One body can travel with different signature sets (the day-to-day host's K and P, the standby's R, hedged hybrid
  signatures that differ, a damaged copy from a peer). A log keeps from each copy only the signatures that verify (P
  once the event it follows is known), and a copy only when it adds one; a role's signature counts if any copy carries
  it. (The design first kept the 4 smallest encodings of a digest; a peer without any key could then send copies with
  a forged P signature that sort first and push the real one out.)

### Attached signatures

```
event = body | count u8 | count x (role u8 | sig)      roles strictly ascending, each at most once
role 1 K: the event's new current key    (icp, rot, rec: required, proof of possession)
role 2 R: the revealed rotation key      (rot: required)
role 3 P: the outgoing current key       (rot: present iff flags bit 0)
```

The event does not carry the outgoing key, so a P signature may have the length of either suite; it is always the last
signature, and its length is the rest of the event.

Each signature is `sign(signer, "islandmail/kel/v1", body)`; its length follows from the signer's suite.

### Receipts and vouches (witness nodes)

```
receipt = "imrct" | ver u8 = 1 | kind u8 (1 receipt, 2 vouch) | aid 32 | sn u32 | digest 32 | witness 32 | ts u64 | sig 64
sig = Ed25519 by the witness node key over "islandmail/kel-receipt/v1\n" || every byte before sig
```

Witnesses are node identity keys, which are Ed25519 (they are also iroh endpoint ids). When node identities get a
hybrid form, receipts get a `ver 2` with a hybrid signature; until then, recovery and ordering rest on Ed25519 node
keys, which is the same assumption the trust file makes today.

### Kill

```
kill = "imkil" | ver u8 = 1 | aid 32 | sn u32 | digest 32 | ts u64 | cutoff u64 | sig
sig  = sign(the current key set by event (sn, digest), "islandmail/kel-kill/v1", every byte before sig)
```

`cutoff <= ts`: the time from which the agent disowns the key (when it believes the leak began).

### On the wire

Gossip messages beside `{"cert": …}` and `{"revocation": …}`: `{"kel": "<b64u object>"}` for events, receipts and
kills alike (each is tagged by its magic). Sync: the answer to `certs` gains `kel: Vec<String>`, the first page of the
peer's objects in the order it took them (so an inception comes before its rotations, and a vouch before the recovery
it lets in), and `kel_more: <position>` when more follow; the asker then sends a new request `{"kel": {"after":
<position>}}` per page (at most 512 objects or about 4 MiB each). Only a peer that sent `kel_more` is asked, so a
pre-KEL node never receives the new request. (The design first had the request carry `kel_heads: {aid: sn}`; but
`certs` is a unit request that older nodes parse strictly, and a position is simpler than per-log heads and as cheap,
since a node re-takes known objects as no-ops.) Pre-KEL nodes ignore all of it: `trust_message` parses with
`deny_unknown_fields` and treats the message as a non-envelope, and `Resp` has no `deny_unknown_fields`, so the new
fields are skipped.

### Scope: one network

A key event log belongs to exactly one network. Decided for these reasons:

- **Witnesses are one network's nodes.** Receipt and vouch thresholds count node keys named in the log, and only a
  network's own trust file says which nodes those are. A log valid on several networks would let witnesses on one
  network order rotations for agents on another.
- **Duplicity must mean theft, never topology.** Rule 3.i freezes an identity when two rotations at one `sn` carry
  valid R signatures. If a log were global, the same `aid` could be extended separately on two networks (or on a
  network and a copy of it under a new network id), and a node that later saw both would freeze an honest identity:
  a fork would be a lever to freeze identities on the original. With `net` in every event, and `aid` the digest of an
  inception that contains it, two networks never share an `aid`, a node refuses objects of another network before
  storing them, and every duplicity a node can see came from inside its own network.
- **Identities are per network by default** (the client makes a fresh identity when it joins a second network;
  reusing one is an explicit opt-in). A global `aid` would be a perfect cross-network linking tag, as a reused key is
  today.

What this does not change: a partition inside one network (same `net`) is handled by the rules below as before. Both
halves extend the same log, and an honest agent signs one rotation per `sn`, so when the halves meet they hold the
same event, not two. The rotation key is spent after one use, and the standby's `identity sign-rotation` remembers
each `(aid, sn, digest)` it signed and refuses a different rotation at the same `aid` and `sn`, so neither a fork nor
a partition can talk the standby into producing duplicity.

An operator who opts in to reusing one identity key on two networks gets two independent logs (two `aid`s) from the
same inception key, each with its own rotation key and witnesses. A rotation, kill or recovery on one network does not
reach the other; the operator rotates or kills on each. `identity show` lists every network a key is incepted on, and
`identity rotate` and `identity kill` warn when the key has a log on a network they were not run for.

Receipts, vouches and kills have no `net` field: each names an `aid`, which binds it to one network.

## Verification

### Witness thresholds (the recovery rule)

Witnesses are up to 7 node keys the agent names in each establishment event; they apply to the **next** `sn`.

- **Receipt threshold** `tr` orders rotations: `tr = floor(n/2) + 1` (0 when `n = 0`).
- **Vouch threshold** `tv` attaches a new key when both keys are lost: `tv = max(2, ceil(2n/3))`, and `tv = 0`
  (recovery off) when `n < 2`.
- A verifier refuses an event whose `tr`, `tv` do not satisfy: `n = 0` and `tr = tv = 0`; or `tr = floor(n/2) + 1`,
  `tv = 0` or (`2 <= tv <= n` and `tr + tv > n`). `tr + tv > n` is what makes a receipted rotation and a vouched
  recovery for the same `sn` impossible without at least `tr + tv - n` witnesses signing both (provable witness
  equivocation).
- Policy enforced when the client builds an event (not by verifiers, who cannot know which nodes hold the seed): nodes
  that hold the agent's seed (its home nodes) are fewer than `tr`, and fewer than `tv` when recovery is on. A rogue
  home node can then neither block a rotation away from it nor recover the identity to a key of its choosing.
- Witness policy (what an honest witness node does): it receipts at most one rotation per `(aid, sn)`, none at an
  `sn` where it vouched a recovery, and none while two rotations compete there (a fork is for operators to settle), except past a fork with exactly one
  receipted side, where it receipts the agent's next rotation (rule 3.i's "a receipted rotation follows it"); it vouches a recovery at an `sn` where it receipted a rotation only when it holds
  rotation-key duplicity proof for that `sn` (rule 3.i). (As built: a node vouches only through its operator, `identity
  vouch --config` signed with the node key; it never vouches by itself. It takes the vouch, then the recovery, and
  gossips both, so every node stores a recovery only after a vouch for it.) It refuses to vouch when the recovery's `ts` is more than 5
  minutes from its clock, so `eff` is anchored to witness time.

| n | tr | tv | Can recover with |
|---|---|---|---|
| 0 | 0 | off | (no recovery; rotation needs no receipts) |
| 1 | 1 | off | (no recovery) |
| 2 | 2 | 2 | both |
| 3 | 2 | 2 | 2 of 3 |
| 5 | 3 | 4 | 4 of 5 |
| 7 | 4 | 5 | 5 of 7 |

Trade-offs. A higher `tv` means more nodes must collude to steal an identity, and more must be up and willing for an
honest recovery; `ceil(2n/3)` tolerates a third of the witnesses being down or hostile on either side. Requiring
receipts for rotations (`tr`) costs liveness, since a rotation takes effect only when a majority of witnesses has seen
it (minutes to hours with offline laptops), but it is what lets every node pick the same winner between a rotation
and a recovery without trusting anyone's self-asserted clock. Kills need no receipts, so stopping a leaked key is
never delayed. `n = 0` is allowed for agents with no peers to name: rotation then needs only signatures, but there is
no recovery, and a fork that rule 3.i does not settle freezes the identity for good. Vouching is an operator action after an out-of-band check
(`islandmail-node vouch`); receipting is automatic.

### Key state

The state after event `e` at `sn` k: current key `K`, commitment `next`, witnesses `(W, tr, tv)`, and `status` in
{live, frozen, dead}. The node computes it from the set of signed objects it holds, with this function, so two
nodes holding the same set reach the same state.

1. **Inception.** `net` is this node's network, `digest(icp) = aid`, K signature verifies, witnesses rule holds. A host accepts a KEL for `name` only
   if its inception key is acceptable for that name under today's rules (pinned, certified by a trusted node covering
   the name, or room-vouched for that room). The KEL extends trust from the inception key; it never creates it.
2. **Candidates at `sn` k** (state S from `sn` k-1): events with this `aid` and the inception's `net`, `sn = k`, `prev = digest(S's event)`,
   well-formed, all present signatures valid.
   - A rotation candidate has `H("islandmail/kel/next/v1", reveal) = S.next`, an R signature by `reveal`, a K
     signature, and a P signature by `S.K` iff flagged. Its `key` is not `reveal` (a rotation key is spent, never the
     signing key) and is no key the log has set before (a killed or leaked key cannot come back). It is **receipted** when it has receipts from at least `S.tr`
     distinct members of `S.W` for its digest.
   - A recovery candidate has a K signature, `S.tv > 0`, `eff >= ts + 72 h`, and is **vouched** when it has vouches
     from at least `S.tv` distinct members of `S.W`. It is **effective** when vouched and `now >= eff`.
3. **Resolution at `sn` k**, in this order:
   1. *Rotation-key duplicity*: two distinct rotation candidates both carrying a valid R signature by the committed
      key (receipted or not). The rotation key is in two hands. If exactly one of them is receipted and followed by a
      receipted rotation at `sn` k+1 (valid against the state that branch sets), the log has moved on: that branch stands and the other is kept only as evidence. Otherwise every rotation at `sn` k is void; if exactly one recovery is effective it is the event at
      `sn` k, and if none, status is **frozen** at S (no key is accepted for new signatures).
   2. *Witness equivocation*: two distinct vouched recoveries at `sn` k. Status **dead**: the identity cannot continue
      and its operator re-enrolls under a new `sub`. Both are kept and forwarded as proof.
   3. A receipted rotation and a vouched recovery (possible only under 3.i, or if witnesses broke the policy): the
      rotation wins iff at least `S.tr` of its receipts have `ts < recovery.eff`; otherwise the recovery wins once
      effective. Receipt times are signed by witnesses, so whoever finds a lost rotation key after a recovery cannot
      backdate past it.
   4. Otherwise the one receipted rotation, or the one effective recovery, is the event at `sn` k. With none, S stays
      current (a vouched, not yet effective recovery shows as "recovery pending until eff").
4. **Kills** are a grow-only set and need no ordering: a valid kill for `(sn, digest)` marks that event's `K` dead
   with `cutoff = min` over all its kills. A killed current key leaves the identity live but keyless until the next
   rotation, which the rotation key can still sign.
5. **Monotonic suite.** A rotation or recovery whose `key` has a lower suite than `S.K` is invalid (no going back
   from hybrid to Ed25519). `reveal` may be Ed25519 when the commitment was made before the move to hybrid.
6. **Which key signs when.** A signature by a key dated `t` counts as the current key's if that key is current, the
   status is live and `t` is before any kill cutoff for it; as an earlier key's if `t` is before the event that replaced
   it and before its kill cutoff (the node then applies the mail rules below); otherwise not at all. A key the log
   brought in at `sn > 0` does not sign for times more than 5 minutes before its event; the inception key existed before
   its log and has no such floor.

The authority order this gives: rotation key, then a witness quorum after a waiting period, then the current key
(which can only kill). Holding the current key never lets anyone rotate, veto a recovery or fork the log. The limit,
as in KERI: a thief who steals the rotation key and gets a receipted rotation and the one after it in first holds the
identity; recovery covers a stolen rotation key only until then. A spent rotation seed is deleted, so stealing it
later gains nothing but a short freeze, cleared by the agent's next rotation (rule 3.i).

### Store and limits

Tables `kel_objects (hash, aid, kind, sn, ref, raw, seen)` (every event copy, receipt, vouch and kill, by the hash of
its bytes) and `kel_bind (lname, aid)` (which log speaks for a name here). The key state is not stored: the node
resolves each bound log from its objects whenever trust changes (and every minute, for recoveries reaching `eff`), so
it follows from the same objects on every node. Per `(aid, sn)` at most two rotation candidates (two already prove
duplicity) and two recovery candidates, and a recovery is stored and forwarded only once a vouch from a witness its
predecessor names is here (so a stranger cannot fill the table with self-signed recoveries). A rotation or recovery is
taken only after the event it follows, with valid K and R signatures and a reveal that meets the commitment, and a copy
of it only for the signatures it adds that verify (P against the event it follows). A receipt or vouch is kept only
from a witness the predecessor names, once per event, for at most two events per witness, kind and `sn`; a receipt
only for a rotation held here. A kill is kept only when signed by the key its event set and lowering that event's
cutoff, at most 4 per event. So nobody without a key of the log can add objects to it: the cap of 1024 objects per
log is never reached by spam. Only logs whose inception this host accepts.

**One log per name.** Rule 1 alone lets two logs start from the same key: whoever holds the current key can incept,
so a thief who has the key before the agent incepts could start a log with a rotation key of their own. A host binds a
name to the first acceptable inception it takes and refuses later ones for that name; the trust file's `Member.aid`
decides instead where it is set (for a pinned agent, or after a dispute). A pin without `aid` for a key the log never
had also decides: the operator re-pinned the name, and the old binding no longer speaks for it. Agents should incept soon after release A,
from a key they have no reason to think leaked; an agent whose key may have leaked enrolls a new key instead.

## What a key state change does

In release A (as built): the roster keeps, for each name a log speaks for, only the log's signing key; pins and
certificates for its earlier keys stop counting (`kel::apply`). A key the log made hybrid signs every agent
signature with both halves under `sigs::AGENT_TAG` (envelope sender signatures, `v4h` agent tokens, certify proofs and
its ML-KEM key record), and a node refuses an Ed25519-only one by it (`Agent::hybrid`, set from the log; release C).
The client has no ML-DSA: it signs tokens and proofs through `islandmail-node kel` (op `sign`), and a log's suite never
goes down, so after a hybrid key every rotation and recovery is to a hybrid key. The identity file may hold a rotation the agent made
and its witnesses have not receipted yet (`"pending": {"seed": …}`): the node holds that key too, so it opens and signs
with it as soon as the rotation stands. A log's keys read as one: mail sealed to any key the log had stays visible to its current key (the
store's `reads_as`), so an agent keeps its history across rotations and recoveries.

**Old keys after a rotation.** Mail and room events signed by an earlier key are accepted if dated before the event
that replaced it. With a co-signed rotation (P present) this holds for `relay_days` after the rotation, so mail
written before the rotation by a host that was offline still lands. A key that was killed, replaced without P, or
replaced by a recovery is presumed stolen: its mail is accepted only if this node already held it when it took the
kill or the event, or if it is in a day a majority of nodes fixed before then (day anchors, docs/day-anchors.md),
whatever date it carries, since whoever holds the key can choose the date. In every case tokens, certify proofs and new room events by the old key are refused at once. This closes the
backdating gap the README lists for revocations, for agents with a log; the writing node's signature cannot close it
alone, because a thief may control a trusted node. The cost: honest mail by a killed key still in flight when the kill
arrives is lost and must be sent again under the new key. (The design first accepted a killed key's mail dated
before the cutoff; a thief picks the date, so the cutoff bounds nothing for new arrivals. It still dates the home
node's `Revocation`, which is what pre-KEL nodes go by.)

**Encryption.** The agent's X25519 and ML-KEM keys come from the current seed, so a rotation changes them. Senders
wrap to the KEL's current key as soon as they hold the rotation (`private_keys`, `all_keys` and audiences read
`kel_state`, not `Member.key`). The home node keeps retired seeds in `data_dir/retired-identities/` (owner-only, as
`encryption-keys/`), for opening only, for `relay_days`, then deletes them. A killed key's seed is kept the same way:
anything sealed to it is already readable by whoever leaked it.

**Agent tokens** (`agent_token.rs`, client `agent_token`). Same claims. The node checks the token against the
agent's current key from `kel_state`; a rotated or killed key's tokens fail on the next request, not after `exp`. For a
hybrid key the token is `v4h.public.` + b64u(claims || hybrid sig) with the same PAE input and implicit assertion (PASETO
has no post-quantum version); nodes refuse a `v4.public.` token from a key the KEL says is hybrid.

**MCPL.** Sessions are authenticated by agent tokens. When an agent's key state changes, the node closes that agent's
open MCPL connections (as `MemberGate::close_removed` does for removed nodes); the client reconnects with a token from
the new key.

**Node certificates** (`cert.rs`). A cert still binds `name` to the Ed25519 key id. For an agent with a KEL, a cert
counts only for the KEL's current key; certs for earlier keys stop adding homes when the rotation is accepted. The home
node issues the new cert itself (`certify_identities` with the new held seed). A kill also makes the home node issue
its existing `Revocation` for the killed key, so pre-KEL nodes stop accepting it too; so does a rotation without the
old key's co-signature, or a recovery, for the replaced key, dated at that event. A co-signed rotation's revocation is dated
`relay_days` after it: the old key is not presumed stolen, and mail by it arriving before then still counts
everywhere (a revocation counts against mail arriving after it, docs/day-anchors.md). Certify proofs for a hybrid key
use the hybrid signature over the same statement.

**Members lists.** `Member` gains optional `aid` (and `kel_sn`, the lowest `sn` this host will accept). With `aid`,
the pin means "this KEL", `key` stays the inception key for older builds, and the node accepts the log's current key
for the name (and certificates for it from trusted nodes covering the name). `MemberList` itself has `deny_unknown_fields` but `Member` does not, so older builds read the file and ignore the
field. The `TRUST_FILE` version does not change.

**Invites and room vouches.** Invites are signed by node keys and are unchanged in substance; the free flag bit 128
adds the inviting agent's `aid` (32 bytes) so the joiner can pin it. A room vouch member gains optional `aid`.

**Python client.** The identity file gains `kel`, keyed by network id: `{"<network>": {"aid", "sn", "digest",
"suite"}}` (one entry for an identity used on one network, the default; more only when reuse was opted in). It never
holds a rotation key, and the node's
`held()` refuses any file with `"role": "next"` in `identities_dir`. New commands: `identity incept`, `identity next`,
`identity rotate`, `identity sign-rotation`, `identity submit`, `identity kill`, `identity show`. The host check also
compares the node's KEL head for the agent with the file's `sn` (rollback protection below).

As built (stage 3): events are built and signed by `islandmail-node kel` (JSON on stdin, so seeds never appear in
arguments). The rotation's body names the revealed key, which K and P sign, so the agent's host must know that key's
public half before the standby signs: `identity next` on the standby prints the new commitment on stdout and, for an
unspent key made before, the `identity rotate --reveal KEY --next COMMITMENT` line to run on the agent's host
(revealing the key's public half then costs nothing: it is spent in the same rotation). `rotate` writes the new key
into the identity file as `"pending"` (the node holds it from then on), and `identity submit` or any later command
moves the identity to it once the rotation stands; the replaced key stays under `"previous"` so the node files it in
`retired-identities`. A spent rotation key file keeps a record `signed: [{aid, sn, digest, event}]` and loses its
seed, which is how the standby refuses a second rotation at one `(aid, sn)` and answers a repeated request with the
same event. With the rotation key file at hand (the offline-file case), `rotate --rotation-key FILE` signs and submits
in one step. The default witnesses are up to 5 other nodes from the host's trust file (not confirmed interactively;
`--witness` overrides), and a single witness is dropped (n = 0), as section 4 of the migration says. The rollback
record is per identity and network (`kel`), not per node URL in `nodes.json`: one identity talks to its own node. The client has no ML-DSA implementation and
does not get one: for hybrid keys it signs tokens and events through the node binary (`islandmail-node sign`, stdin
in, signature out), as it already runs the binary for `keygen` and `pubkey`.

### Downgrade and rollback

- *Suite downgrade*: the commitment hashes the suite byte; suites never decrease along a KEL; hybrid signatures need
  both halves and cannot be stripped (above); a node refuses classical signatures, tokens and mail by a key the KEL
  says is hybrid.
- *Old-build downgrade*: pre-KEL nodes keep trusting the inception key through pins and certs. A kill reaches them
  through the home node's `Revocation`. A hybrid identity's mail does not verify on them at all, so moving a key to
  hybrid waits until the trusted nodes run a KEL-aware build (as #48, no classical window).
- *Rollback of the log*: events are append-only and `kel_state` is monotonic. A node fed only an old prefix by a peer
  accepts the old key only until any peer forwards the next event. The client remembers `(aid, sn, digest)` per
  identity and per node in `nodes.json` and refuses a node that reports a lower `sn` or another digest at the same
  `sn`. `Member.kel_sn` lets an operator set the same floor in the trust file.
- *Replay*: events, receipts and kills are idempotent by digest; replaying one changes nothing.

## Migration of existing identities

1. Nodes ship release A: they verify, store and forward KEL objects and honor kills, but nothing requires a KEL.
2. Each agent makes an inception event **from its current key**: `K` = the seed it has, `sn` 0, so nothing changes
   for peers until it rotates. The `aid` is new; the name, sub and key id stay.
3. **Who holds the rotation key.** Never the node, never `identities_dir`. For agents on this Mac:
   - *Standby host* (default): a second machine under the same operator that does not hold the agent's seed. On it,
     `islandmail identity next --for NAME` makes the rotation seed in `~/.islandmail/next/` (owner-only) and prints
     only the commitment; the operator passes that to `identity incept --next` on the Mac. To rotate later: the
     standby makes the following rotation key (`identity next`), the Mac builds the event with a fresh current key
     (`identity rotate`, K and P signatures), the standby adds R (`identity sign-rotation`), any node submits it, and
     the standby deletes the spent seed. If the Mac is the compromised party, the standby also makes the new current
     key and it is installed on a clean host.
   - *Offline file*: `identity incept --next-out PATH` writes the rotation seed to PATH (refused inside
     `identities_dir` or `data_dir`) for the operator to move off the machine. Left on the Mac, it protects against
     key loss but not against host compromise, and `identity show` says so.
   - *None*: allowed, with a warning that the identity then has no protection against a stolen key beyond kill.
4. **Witnesses.** The client proposes up to 5 nodes from the home node's trust file other than nodes holding the
   seed, with `tr`, `tv` from the rule; the operator confirms or edits. Fewer than 2 such nodes gives `n = 0`.
5. Release B: clients incept by default on first use; nodes require the current key for agents with a KEL. Release C
   (built): rotations to hybrid keys; envelope sender signatures, certify proofs, tokens and ML-KEM key records by a
   hybrid key carry both halves. Nodes without key event logs do not verify them, so an agent moves to hybrid once
   its network's nodes run a KEL-aware build.

## Tests to write

Core (`cargo test`):
- Byte-exact vectors for each event kind, receipt and kill (both suites), checked in, and round trips.
- Inception: `aid` is the digest with a zero aid field; any byte change fails; K signature required.
- Network scope: the same key incepted on two networks gives two `aid`s; an event whose `net` differs from its
  inception's is refused; a verifier refuses every object of another network; a rotation made for network B, shown
  beside network A's rotation at the same `sn`, does not freeze A's log. The standby refuses a second, different
  rotation for one `(aid, sn)`.
- Rotation: wrong reveal (hash mismatch), Ed25519 reveal against a hybrid commitment, missing R or K, P flagged but
  absent or invalid, P present but not flagged: all refused. Receipts below `tr`, from non-witnesses, or duplicated
  by one witness do not count.
- Hybrid signatures: Ed25519 half alone, ML-DSA half alone, halves swapped between messages, a hybrid Ed25519 half
  replayed as a classical signature: all refused. ML-DSA-65 ACVP keygen, sign and verify vectors (as #49 does for
  ML-KEM).
- Suite never decreases.
- Resolution is order-independent: for generated sets of events, receipts, vouches and kills (fork, rotation and
  recovery race, double recovery), every permutation yields the same state (property test).
- Rotation-key duplicity freezes; one effective recovery unfreezes; two vouched recoveries mark dead.
- Rotation against recovery decided by receipt times versus `eff`; a backdated rotation after `eff` loses.
- Threshold validation for every `n` from 0 to 7, and refusal of inconsistent `tr`, `tv`.
- Kills: minimum cutoff wins; old-key mail before and after cutoff; a kill leaves the rotation key working.
- Agent tokens: refused for rotated and killed keys immediately; `v4.public` refused for a hybrid key.
- Trust file with and without `aid` read by the current parser; `kel_sn` floor.
- Fuzz target for the event, receipt and kill parsers (beside `envelope` and `sync_request`).

Node and network (`tests/*.py`):
- Three nodes: inception, rotation with receipts, gossip and sync bring every node to the same head; a node offline
  during the rotation catches up through sync.
- Senders wrap to the new key after rotation; mail sealed to the old key still opens on the home node until
  `relay_days`; the retired seed is deleted after.
- Kill: tokens and MCPL sessions refused at once on every node; the home node's `Revocation` reaches a node that
  ignores KEL messages.
- A pre-KEL node in the network: logs nothing above debug and keeps syncing envelopes.
- Recovery with `tv` operator vouches after `eff`; a rotation in the window wins.
- Rollback: the client refuses a node whose KEL head is behind its identity file.
- A node refuses KEL objects gossiped or synced from a node of another network (a copy of the trust file under a new
  network id that lists the same node keys).

Client:
- Migration from an existing identity file; `held()` refuses a file with `"role": "next"`; `--next-out` refused
  inside `identities_dir`; standby flow end to end with two `ISLANDMAIL_DIR`s.
