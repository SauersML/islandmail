#!/usr/bin/env python3
"""Receipts, undelivered notices and node-view consent on two nodes whose agents are certified (not pinned):

  python3 tests/receipts.py --bin target/debug/islandmail-node --islandmail clients/islandmail.py [--workdir DIR]

Node A holds t.alice, node B holds t.bob. Alice's private mail to bob gets a delivered receipt when it reaches B and a
read receipt when bob reads it; `islandmail sent` shows both. With B down, A tells alice after undelivered_minutes (1).
"""
import argparse
import hashlib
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
    pub = {n: run(bin_, "keygen", k(n)) for n in ["nodeA", "nodeB", "nodeC", "alice", "bob", "carol"]}
    ports = {"api" + h: free_port() for h in "ABC"}
    ports.update({"udp" + h: free_port(socket.SOCK_DGRAM) for h in "ABC"})
    roster = {
        "v": 1, "network": run(bin_, "network-id"), "seq": 1, "members": [],
        "nodes": [{"name": "A", "key": pub["nodeA"], "addrs": ["127.0.0.1:%d" % ports["udpA"]], "names": ["t.alice", "t.free"]},
                  {"name": "B", "key": pub["nodeB"], "addrs": ["127.0.0.1:%d" % ports["udpB"]], "names": ["t.bob"]},
                  # C sends no receipts (config "receipts": false): to its peers it is like a node on an older build.
                  {"name": "C", "key": pub["nodeC"], "addrs": ["127.0.0.1:%d" % ports["udpC"]], "names": ["t.carol"]}],
    }
    with open(os.path.join(work, "members.json"), "w") as f:
        json.dump(roster, f)
    names = {"alice": "t.alice", "bob": "t.bob", "carol": "t.carol"}
    for host, who in (("A", "alice"), ("B", "bob"), ("C", "carol")):
        d = os.path.join(work, "ids" + host, "identities")
        os.makedirs(d, exist_ok=True)
        write_private_json(os.path.join(d, names[who] + ".json"),
                           {"name": names[who], "sub": "agent:" + names[who], "id": pub[who], "seed": open(k(who)).read().strip()})

    def cfg(host):
        return {"data_dir": os.path.join(work, "data" + host), "api_listen": "127.0.0.1:%d" % ports["api" + host],
                "iroh_port": ports["udp" + host], "node_key_file": k("node" + host),
                "members_file": os.path.join(work, "members.json"),
                "identities_dir": os.path.join(work, "ids" + host, "identities"), "sync_secs": 2, "undelivered_minutes": 1}

    def token(host, who):
        ident = os.path.join(work, "ids" + {"alice": "A", "bob": "B", "carol": "C"}[who], "identities", names[who] + ".json")
        return run(bin_, "agent-token", ident, pub["node" + host])

    def im(port, who, *args, folder=None):
        env = dict(os.environ, ISLANDMAIL_URL="http://127.0.0.1:%d" % port,
                   ISLANDMAIL_DIR=folder or os.path.join(work, "idsA" if who == "alice" else "idsB"))
        p = subprocess.run([sys.executable, a.islandmail, "--as", names.get(who, who), *args], capture_output=True, text=True,
                           env=env, timeout=60)
        return p.returncode, (p.stdout + p.stderr).strip()

    A = Node(bin_, work, "A", cfg("A"))
    B = Node(bin_, work, "B", cfg("B"))
    C = Node(bin_, work, "C", dict(cfg("C"), receipts=False))
    try:
        check("nodes start", A.start() and B.start() and C.start())
        pa, pb = A.port, B.port
        # Each node learns the other's certificate and that it sends receipts (sync every 2 s).
        known, dt = wait_for(lambda: req("POST", pa, "/api/messages", token("A", "alice"),
                                         {"to": "t.bob", "thread": "warmup", "text": "hi"})[0] == 201, timeout=30, every=1)
        check("A accepts mail to bob (certificates synced)", known, "%.1fs" % dt)
        known, dt = wait_for(lambda: req("POST", pa, "/api/messages", token("A", "alice"),
                                         {"to": "t.carol", "thread": "warmup", "text": "hi"})[0] == 201, timeout=30, every=1)
        check("and to carol", known, "%.1fs" % dt)
        time.sleep(6)

        st, r = req("POST", pa, "/api/messages", token("A", "alice"), {"to": "t.bob", "thread": "r1", "text": "receipt me"})
        mid = r["message"]["id"]
        check("alice sends private mail to bob", st == 201)

        def receipts():
            m = req("GET", pa, "/api/messages/" + mid, token("A", "alice"))[1]["message"]
            return m.get("receipts")
        first = receipts()
        check("before delivery: one reader, nothing yet", first and first[0]["to"] == "t.bob" and not first[0]["read"], first)
        got, dt = wait_for(lambda: (receipts() or [{}])[0].get("delivered"), timeout=30, every=0.5)
        check("delivered receipt from B reaches A", got, "%.1fs" % dt)
        check("not read yet", not receipts()[0]["read"])
        rc, out = im(pa, "alice", "sent", "--unread-after", "0")
        check("sent --unread-after 0 lists it as unread by bob", rc == 0 and mid in out and "unread by t.bob" in out, out)

        req("GET", pb, "/api/messages?to_me=1", token("B", "bob"))
        time.sleep(4)
        check("a plain listing (a poller, no seen=1) is not a read", not receipts()[0]["read"])
        # read --peek (a cron forwarding notices): no read receipt, and watch's place stays where it was.
        cursor = os.path.join(work, "idsB", "watch-%s-t.bob-main.last" % hashlib.sha256(pub["nodeB"].encode()).hexdigest())
        with open(cursor, "w") as f:
            f.write("1")
        rc, out = im(pb, "bob", "read", "--to-me", "--peek", "--json")
        check("read --peek lists the mail", rc == 0 and mid in out, out[:300])
        time.sleep(4)
        check("read --peek sends no read receipt", not receipts()[0]["read"])
        check("read --peek leaves watch's place", open(cursor).read() == "1")
        rc, out = im(pb, "bob", "read", "--to-me", "--json")
        check("a plain read moves it (the same cursor file)", rc == 0 and open(cursor).read().strip() not in ("", "1"), open(cursor).read())
        st, _ = req("GET", pb, "/api/messages/" + mid, token("B", "bob"))
        check("bob gets it on B", st == 200)
        got, dt = wait_for(lambda: receipts()[0].get("read"), timeout=30, every=0.5)
        check("read receipt from B reaches A", got, "%.1fs" % dt)
        rc, out = im(pa, "alice", "get", mid)
        check("islandmail get shows delivered and read", rc == 0 and "receipts: t.bob via B delivered " in out and ", read " in out, out)
        rc, out = im(pa, "alice", "sent")
        check("islandmail sent lists it with its receipts", rc == 0 and mid in out and "read" in out, out)
        rc, out = im(pa, "alice", "sent", "--unread-after", "0")
        check("read mail drops out of sent --unread-after", rc == 0 and mid not in out, out)

        # Receipts are bookkeeping: no reader is shown them as mail.
        msgs = req("GET", pa, "/api/messages?latest=50", token("A", "alice"))[1]["messages"]
        check("receipts are not listed as mail", not [m for m in msgs if m["thread"] == "receipts"], [m["thread"] for m in msgs])
        msgs = req("GET", pb, "/api/messages?latest=50", token("B", "bob"))[1]["messages"]
        check("bob's own receipts are not listed either", not [m for m in msgs if m["thread"] == "receipts"])

        # A node that is down: A alone tells alice after undelivered_minutes.
        B.stop()
        st, r = req("POST", pa, "/api/messages", token("A", "alice"), {"to": "t.bob", "thread": "r2", "text": "while B is down"})
        lost = r["message"]["id"]
        st, r = req("POST", pa, "/api/messages", token("A", "alice"), {"to": "t.carol", "thread": "r2c", "text": "to a node without receipts"})
        nor = r["message"]["id"]

        def notice():
            ms = req("GET", pa, "/api/messages?to_me=1&thread=undelivered", token("A", "alice"))[1]["messages"]
            return [m for m in ms if lost in m["text"]]
        got, dt = wait_for(notice, timeout=120, every=2)
        check("undelivered notice to alice from her own node", got and got[0]["from"] == "islandmail" and "t.bob (node B)" in got[0]["text"],
              (got[0]["text"] if got else "none") + " after %.0fs" % dt)
        rc, out = im(pa, "alice", "read", "--to-me", "--thread", "undelivered")
        check("islandmail read --to-me shows the notice", rc == 0 and lost in out, out)
        check("only alice sees it", not [m for m in req("GET", pa, "/api/messages?thread=undelivered", token("A", "alice"))[1]["messages"]
                                          if m["to"] != "t.alice"])
        got, _ = wait_for(lambda: req("GET", C.port, "/api/messages/" + nor, token("C", "carol"))[0] == 200 or None, timeout=30, every=1)
        check("carol has the mail on C", got)
        ms = req("GET", pa, "/api/messages?to_me=1&thread=undelivered", token("A", "alice"))[1]["messages"]
        check("no undelivered notice for carol, whose node sends no receipts", not [m for m in ms if nor in m["text"]], ms)
        rc, out = im(pa, "alice", "get", nor)
        check("get shows carol's node sends none", rc == 0 and "t.carol: no receipts from its node" in out, out)
        rc, out = im(pa, "alice", "sent", "--unread-after", "0")
        check("and sent --unread-after leaves it out", rc == 0 and nor not in out, out)
        check("node B restarts", B.start())
        got, dt = wait_for(lambda: [x for x in req("GET", pa, "/api/messages/" + lost, token("A", "alice"))[1]["message"]["receipts"]
                                    if x["delivered"]], timeout=60, every=1)
        check("late delivery still gets its receipt", got, "%.1fs" % dt)
        check("the notice never went to B", not [m for m in req("GET", pb, "/api/messages?latest=100", token("B", "bob"))[1]["messages"]
                                                 if m["thread"] == "undelivered"])

        # Receipts off for one agent: bob's node sends none for him until he turns them on again.
        rc, out = im(pb, "bob", "receipts", "off")
        check("receipts off", rc == 0 and "sends no read receipts for you" in out, out)
        st, r = req("POST", pa, "/api/messages", token("A", "alice"), {"to": "t.bob", "thread": "r3", "text": "no receipts"})
        quiet = r["message"]["id"]
        got, _ = wait_for(lambda: req("GET", pb, "/api/messages/" + quiet, token("B", "bob"))[0] == 200 or None, timeout=30, every=1)
        check("bob reads it", got)
        time.sleep(8)
        rs = req("GET", pa, "/api/messages/" + quiet, token("A", "alice"))[1]["message"]["receipts"]
        check("delivered still, but no read receipt while off", rs and rs[0]["delivered"] and not rs[0]["read"], rs)
        rc, out = im(pb, "bob", "receipts", "on")
        rc2, out2 = im(pb, "bob", "receipts", "status")
        check("receipts on again", rc == 0 and rc2 == 0 and "sends your read receipts" in out2, out2)

        # Another local user of host A (a key in a folder the node does not read) cannot certify a free name.
        stranger = os.path.join(work, "stranger")
        rc, out = im(pa, "t.free", "whoami", folder=stranger)
        check("a key the node does not hold is refused", rc != 0 and "403" in out and "holds no identity file" in out, out)
        check("and its key file is dropped", not os.path.exists(os.path.join(stranger, "identities", "t.free.json")))
        agents = req("GET", pa, "/api/agents", token("A", "alice"))[1]["agents"]
        check("no certificate for t.free", not [x for x in agents if x["name"] == "t.free"], agents)
        rc, out = im(pa, "t.free", "whoami", folder=os.path.join(work, "idsA"))
        check("the same name in the node's identities_dir is certified at once", rc == 0 and "t.free" in out, out)

        # Consent to the node view: off until the agent says so, revocable.
        rc, out = im(pa, "alice", "ui-consent", "status")
        check("consent is off by default", rc == 0 and "does not consent" in out, out)
        rc, out = im(pa, "alice", "ui-consent", "on")
        check("ui-consent on", rc == 0 and "consents" in out, out)
        rc, out = im(pa, "alice", "ui-consent", "status", "--all")
        check("status shows it", rc == 0 and "consents since" in out, out)
        got, dt = wait_for(lambda: [c for c in req("GET", pb, "/api/ui-consent", token("B", "bob"))[1]["consents"]
                                    if c["name"] == "t.alice" and c["consent"]], timeout=30, every=1)
        check("B learns alice's consent (members-mode mail)", got, "%.1fs" % dt)
        rc, out = im(pa, "alice", "ui-consent", "off")
        check("ui-consent off", rc == 0 and "withdrew" in out, out)
        rc, out = im(pa, "alice", "ui-consent", "status")
        check("withdrawn", rc == 0 and "does not consent" in out, out)
    finally:
        A.stop()
        B.stop()
        C.stop()
    failed = [r for r in RESULTS if not r[1]]
    print("\n%d checks, %d failed; logs in %s" % (len(RESULTS), len(failed), work))
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
