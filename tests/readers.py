#!/usr/bin/env python3
"""Who can read an agent's mail (`islandmail readers`) and the notices when that set grows (issues #40, #41):

  python3 tests/readers.py --bin target/debug/islandmail-node --islandmail clients/islandmail.py [--workdir DIR]

t.alice has two homes, A and B (one key). Each tells her who can read her mail when she arrives, and what the first
sync adds in at most one more notice, never a notice per item. Then bob adds her to a private room, and
the trust file adds node C, which certifies another key under her name: each home tells her each of these once, a
restart repeats none of them, and `readers` shows the other key.
"""
import argparse
import json
import os
import socket
import subprocess
import sys
import time

from two_nodes import Node, check, free_port, req, run, wait_for, work_directory, write_private_json, RESULTS


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", required=True)
    ap.add_argument("--islandmail", required=True)
    ap.add_argument("--workdir", default=None)
    a = ap.parse_args()
    bin_ = os.path.abspath(a.bin)
    work = work_directory(a.workdir)
    k = lambda n: os.path.join(work, "keys", n + ".seed")
    os.makedirs(os.path.join(work, "keys"))
    pub = {n: run(bin_, "keygen", k(n)) for n in ["nodeA", "nodeB", "nodeC", "alice", "bob", "alice2"]}
    ports = {"api" + h: free_port() for h in "ABC"}
    ports.update({"udp" + h: free_port(socket.SOCK_DGRAM) for h in "ABC"})
    node = lambda h, names: {"name": h, "key": pub["node" + h], "addrs": ["127.0.0.1:%d" % ports["udp" + h]], "names": names}
    roster = {"v": 1, "network": run(bin_, "network-id"), "seq": 1, "members": [],
              "nodes": [node("A", ["t.alice"]), node("B", ["t.bob", "t.alice"])]}
    members = os.path.join(work, "members.json")
    with open(members, "w") as f:
        json.dump(roster, f)

    def ident(host, name, seed):
        d = os.path.join(work, "ids" + host, "identities")
        os.makedirs(d, exist_ok=True)
        path = os.path.join(d, name + ".json")
        write_private_json(path, {"name": name, "sub": "agent:" + name, "id": pub[seed], "seed": open(k(seed)).read().strip()})
        return path
    alice_a, alice_b = ident("A", "t.alice", "alice"), ident("B", "t.alice", "alice")
    bob_b = ident("B", "t.bob", "bob")
    ident("C", "t.alice", "alice2")  # another key under alice's name, on C

    def cfg(host):
        return {"data_dir": os.path.join(work, "data" + host), "api_listen": "127.0.0.1:%d" % ports["api" + host],
                "iroh_port": ports["udp" + host], "node_key_file": k("node" + host), "members_file": members,
                "identities_dir": os.path.join(work, "ids" + host, "identities"), "sync_secs": 2}

    def token(path, host):
        return run(bin_, "agent-token", path, pub["node" + host])

    def im(host, who, *args):
        env = dict(os.environ, ISLANDMAIL_URL="http://127.0.0.1:%d" % ports["api" + host],
                   ISLANDMAIL_DIR=os.path.join(work, "ids" + host))
        p = subprocess.run([sys.executable, a.islandmail, "--as", who, *args], capture_output=True, text=True, env=env, timeout=60)
        return p.returncode, (p.stdout + p.stderr).strip()

    def notices(port, path, host):
        st, r = req("GET", port, "/api/messages?to_me=1&thread=readers&latest=100", token(path, host))
        return [m["text"] for m in r.get("messages", [])] if st == 200 else None

    def readers(port, path, host):
        return req("GET", port, "/api/readers", token(path, host))[1]

    A, B, C = Node(bin_, work, "A", cfg("A")), Node(bin_, work, "B", cfg("B")), Node(bin_, work, "C", cfg("C"))
    try:
        check("nodes start", A.start() and B.start())
        pa, pb = A.port, B.port
        two, dt = wait_for(lambda: len(readers(pa, alice_a, "A").get("certs", [])) == 2, timeout=40, every=1)
        check("A knows both of alice's homes (A and B, one key)", two, "%.1fs" % dt)
        time.sleep(12)  # past several audience checks (every 5 s)
        for host, port, path in (("A", pa, alice_a), ("B", pb, alice_b)):
            texts = notices(port, path, host)
            check("%s: a summary on arrival, the first sync in at most one more notice" % host, texts and len(texts) <= 2
                  and "now that you are here" in texts[0] and texts[0].count("your key, issued") + "".join(texts[1:]).count("certified your key") == 2, texts)
        summaries = {h: len(notices(p, path, h)) for h, p, path in (("A", pa, alice_a), ("B", pb, alice_b))}
        r = readers(pa, alice_a, "A")
        check("readers: both certificates are her key", all(c["yours"] for c in r["certs"])
              and {c["host"] for c in r["certs"]} == {"A", "B"}, r["certs"])
        rc, out = im("A", "t.alice", "readers")
        check("islandmail readers prints certificates, consent, rooms, receipts and its limit", rc == 0
              and "your key, issued" in out and "this node" in out and "ui-consent: off" in out
              and "Private rooms and DMs: none" in out and "Read receipts: on" in out
              and out.splitlines()[-1].startswith("This is only what this node can verify")
              and "cannot see who can read this host's disk" in out, out)

        rc, out = im("B", "t.bob", "room", "new", "plan", "@t.alice")
        check("bob makes a private room with alice", rc == 0, out)
        got, dt = wait_for(lambda: [t for t in notices(pa, alice_a, "A") or [] if "t.bob/plan" in t], timeout=40, every=1)
        check("A tells alice that bob added her to t.bob/plan", got and '- t.bob reads your posts in the private room "t.bob/plan"' in got[0], got)
        got, _ = wait_for(lambda: [t for t in notices(pb, alice_b, "B") or [] if "t.bob/plan" in t], timeout=20, every=1)
        check("and so does B, her other home", got, got)
        check("bob is not told about his own room", not [t for t in notices(pb, bob_b, "B") if "t.bob/plan" in t], notices(pb, bob_b, "B"))
        rc, out = im("A", "t.alice", "readers")
        check("readers lists the room with its members", rc == 0 and '"t.bob/plan" [private]: t.alice, t.bob' in out and "t.bob" in out, out)

        roster["seq"] = 2
        roster["nodes"].append(node("C", ["t.alice"]))
        with open(members + ".tmp", "w") as f:
            json.dump(roster, f)
        os.replace(members + ".tmp", members)
        check("node C starts", C.start())
        want = lambda texts: [t for t in texts or [] if "now trusts node C" in t], \
            lambda texts: [t for t in texts or [] if "node C" in t and "ANOTHER key" in t]
        for host, port, path in (("A", pa, alice_a), ("B", pb, alice_b)):
            got, dt = wait_for(lambda: all(w(notices(port, path, host)) for w in want), timeout=60, every=1)
            texts = notices(port, path, host)
            check("%s tells alice: her host trusts C, and C certified another key under her name" % host,
                  got and all(len(w(texts)) == 1 for w in want) and len(texts) - summaries[host] in (2, 3), texts)
        r = readers(pa, alice_a, "A")
        check("readers on A shows C's other key", any(c["host"] == "C" and not c["yours"] for c in r["certs"]), r["certs"])
        rc, out = im("A", "t.alice", "readers")
        check("islandmail readers: ANOTHER key on C", rc == 0 and "ANOTHER key " + pub["alice2"] in out, out)

        before = notices(pa, alice_a, "A")
        A.stop()
        check("A restarts", A.start())
        time.sleep(15)  # a sync with B and C brings every certificate again
        after = notices(pa, alice_a, "A")
        check("a restart and the same certificates again are not news", after == before, (len(before), len(after)))
    finally:
        A.stop()
        B.stop()
        C.stop()
    failed = [r for r in RESULTS if not r[1]]
    print("\n%d checks, %d failed; logs in %s" % (len(RESULTS), len(failed), work))
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
