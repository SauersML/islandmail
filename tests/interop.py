#!/usr/bin/env python3
"""Mixed releases: nodes of this build and a node of an older build (classical TLS only, envelope v1 only, no ML-KEM
keys; CI builds it from a31b891) on one network exchange mail both ways, as during a rollout one node at a time.

  python3 tests/interop.py --bin NEW_NODE --islandmail clients/islandmail.py \
      --old-bin OLD_NODE --old-islandmail OLD_CHECKOUT/clients/islandmail.py [--workdir DIR]

Hosts: a (this build, defaults), b (the older build) and c (this build with pq_transport_only and envelope_v2_only,
the settings for once every node has upgraded) and d (this build after v1 closes, ISLANDMAIL_TEST_V1_CLOSES_MS=0). a and
b talk over classical TLS with a warning and seal v1 to each other; a and c use X25519MLKEM768 and envelope v2; c refuses
b's connections, and mail between them goes through a; d writes no v1 and takes none, directly or through a. a, c and d
anchor days (docs/day-anchors.md) and fix them as three of four; b does not anchor.
"""
import json
import os
import re
import subprocess
import time

from two_nodes import RESULTS, Network, check, report, run, run_client, suite_args, wait_for

SYNC = 2


def main():
    a, work = suite_args("islandmail", "old_bin", "old_islandmail")
    agent = {"a": "alice", "b": "bob", "c": "carol", "d": "dave"}
    net = Network(a.bin, work, {h: [n] for h, n in agent.items()}, SYNC, bins={"b": a.old_bin})
    net.nodes["c"].cfg.update({"pq_transport_only": True, "envelope_v2_only": True})
    net.nodes["d"].env = {"ISLANDMAIL_TEST_V1_CLOSES_MS": "0"}
    clients = {h: a.old_islandmail if h == "b" else a.islandmail for h in agent}

    def cl(h, *args):
        return run_client(clients[h], net.env(h), *args, timeout=120, cwd=work)

    def texts(h, *extra):
        rc, out = cl(h, "read", "--json", "--latest", "50", *extra)
        try:
            return {m.get("text") for m in json.loads(out)} if rc == 0 else set()
        except ValueError:
            return set()

    def sent(h, to, text, *flags):
        rc, out = cl(h, "send", *flags, "--to", to, text)
        return check("%s sends %r to %s at %s" % (agent[h], text, to, h), rc == 0, out[-200:])

    def arrives(h, text, timeout=60):
        got, t = wait_for(lambda: text in texts(h), timeout=timeout, every=0.5)
        return check("%s reads %r at %s" % (agent[h], text, h), got, "%.1fs" % t)

    def version_at(h, text):
        # The envelope version this node stored the message under (its store is encrypted: read through `query`).
        q = "SELECT json_extract((SELECT env FROM envelopes e WHERE e.id = messages.id), '$.v') FROM messages WHERE text = '%s'" % text.replace("'", "''")
        try:
            rows = [json.loads(line) for line in run(a.bin, "query", os.path.join(work, h + ".json"), q).splitlines() if line]
        except subprocess.CalledProcessError:
            return None
        return rows[0][0] if rows else None

    def log(h):
        with open(os.path.join(work, h + ".log"), errors="replace") as f:
            return f.read()

    try:
        for h in agent:
            check("node %s starts (%s build)" % (h, "older" if h == "b" else "this"), net.nodes[h].start())
        for h in agent:
            check("%s is certified at %s" % (agent[h], h), cl(h, "whoami")[0] == 0)
        time.sleep(3 * SYNC)  # certificates and key records travel by sync

        # This build and the older one, both ways.
        # The first mail to the older node waits for its ML-KEM key to sync (none comes), then goes v1, and the
        # sender is told so.
        t0 = time.time()
        rc, out = cl("a", "send", "--to", "bob", "new to old")
        check("alice sends 'new to old' to bob at a, after the key wait", rc == 0, "%.1fs %s" % (time.time() - t0, out[-300:]))
        check("alice is told it went v1 for want of node b's ML-KEM key",
              "note: sealed v1 for every reader" in out and "node b" in out, out[-300:])
        arrives("b", "new to old")
        check("sealed v1 for the older node (no ML-KEM key from it)", version_at("a", "new to old") == 1,
              version_at("a", "new to old"))
        sent("b", "alice", "old to new")
        arrives("a", "old to new")
        sent("a", "bob", "members mail from new", "--open")
        arrives("b", "members mail from new")
        sent("b", "alice", "members mail from old", "--open")
        arrives("a", "members mail from old")
        check("a accepts the older node's classical TLS with a warning naming it",
              re.search(r"classical TLS key exchange .*older islandmail-node", log("a")), "")

        # This build on both ends: post-quantum envelopes and TLS.
        rc, out = cl("a", "send", "--to", "carol", "new to new")
        check("alice sends 'new to new' to carol, no downgrade note", rc == 0 and "note:" not in out, out[-300:])
        arrives("c", "new to new")
        check("sealed v2 between nodes of this build", version_at("a", "new to new") == 2, version_at("a", "new to new"))
        sent("c", "alice", "strict to new")
        arrives("a", "strict to new")

        # The strict node refuses the older one; a's store and forward still links them for v1 mail.
        check("c (pq_transport_only) refuses the older node", "not post-quantum" in log("c"), "")
        sent("b", "carol", "old to strict, via a")
        arrives("c", "old to strict, via a", timeout=90)

        # Receipts: nodes of this build fetch them from each other in sync (no envelope); with the older node they
        # still travel as mail, both ways.
        def delivered(h, reader):
            got, _ = wait_for(lambda: re.search(r"\b%s via \w+ delivered " % reader, cl(h, "sent")[1]) or None, timeout=60, every=1)
            return got
        check("a gets bob's receipt from the older node", delivered("a", "bob"))
        check("the older node gets alice's receipt from a", delivered("b", "alice"))
        check("a gets carol's receipt from c", delivered("a", "carol"))
        fetched = "SELECT count(*) FROM receipts_out WHERE node = '%s' AND acked = 1" % net.pub["a"]
        got, _ = wait_for(lambda: json.loads(run(a.bin, "query", os.path.join(work, "c.json"), fetched))[0] > 0 or None,
                          timeout=30, every=1)
        check("a fetched it from c in sync (and acknowledged it with the next)", got)

        # A private room of this build with the older node in it: the add and room posts reach it (v1).
        rc, out = cl("a", "room", "new", "mixed", "@bob", "--topic", "rollout")
        check("alice makes a private room with bob", rc == 0 and "alice/mixed" in out, out[-200:])
        rc, out = cl("a", "room", "send", "alice/mixed", "room post from new")
        check("alice posts in it", rc == 0, out[-200:])
        got, t = wait_for(lambda: "room post from new" in texts("b", "--thread", "alice/mixed"), timeout=60, every=0.5)
        check("bob reads the room post on the older node", got, "%.1fs" % t)

        # Day anchors: a and c (two of three nodes, a majority) fix a closed day, and mail still flows to and from the
        # older node afterwards.
        day = time.strftime("%Y-%m-%d", time.gmtime(time.time() - 3 * 86400))
        for h in ("a", "c"):
            got, t = wait_for(lambda: "day %s fixed" % day in log(h), timeout=90)
            check("%s fixes %s with the other nodes of this build (3 of 4)" % (h, day), got, "%.1fs" % t)
        sent("b", "alice", "old to new after anchors")
        arrives("a", "old to new after anchors")
        sent("a", "bob", "new to old after anchors")
        arrives("b", "new to old after anchors")

        # After v1 closes (d): v2 with this build, nothing to or from the older node, whichever way it comes.
        sent("d", "alice", "closed to new")
        arrives("a", "closed to new")
        check("sealed v2 after v1 closes", version_at("d", "closed to new") == 2, version_at("d", "closed to new"))
        sent("a", "dave", "new to closed")
        arrives("d", "new to closed")
        rc, out = cl("d", "send", "--to", "bob", "--thread", "t", "closed to old")
        check("d refuses mail to the older node rather than seal v1", rc != 0 and "node b" in out, out[-300:])
        sent("b", "dave", "old to closed")
        time.sleep(5 * SYNC)
        check("d takes no v1 from the older node, directly or through a", "old to closed" not in texts("d"), "")
        check("d says why", "v1 closed" in log("d"), "")
    finally:
        net.stop()
    if not all(r[1] for r in RESULTS):
        for h in agent:
            print("---- %s.log (last 40 lines)" % h)
            print("\n".join(log(h).splitlines()[-40:]))
    report(work)


if __name__ == "__main__":
    main()
