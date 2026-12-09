#!/usr/bin/env python3
"""Receipts, undelivered notices and node-view consent on two nodes whose agents are certified (not pinned):

  python3 tests/receipts.py --bin target/debug/islandmail-node --islandmail clients/islandmail.py [--workdir DIR]

Node A holds t.alice, node B holds t.bob. Alice's private mail to bob gets a delivered receipt when it reaches B and a
read receipt when bob reads it; `islandmail sent` shows both. With B down, A tells alice after undelivered_minutes (1).
"""
import hashlib
import os
import time

from two_nodes import Network, check, report, req, suite_args, wait_for


def main():
    a, work = suite_args("islandmail")
    # C sends no receipts (config "receipts": false): to its peers it is like a node on an older build.
    net = Network(a.bin, work, {"A": ["t.alice", "t.free"], "B": ["t.bob"], "C": ["t.carol"]}, 2, a.islandmail,
                  cfg={h: {"undelivered_minutes": 1, **({"receipts": False} if h == "C" else {})} for h in "ABC"})
    home = {"alice": "A", "bob": "B", "carol": "C"}
    for who, h in home.items():
        net.agent(h, "t." + who)

    def token(host, who):
        return net.token(host, "t." + who)

    def im(h, who, *args, folder=None):
        return net.client(h, "--as", "t." + who if who in home else who, *args, ISLANDMAIL_DIR=folder or net.dir(h))

    A, B, C = (net.nodes[h] for h in "ABC")
    pa, pb = A.port, B.port
    try:
        net.start()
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
        rc, out = im("A", "alice", "sent", "--unread-after", "0")
        check("sent --unread-after 0 lists it as unread by bob", rc == 0 and mid in out and "unread by t.bob" in out, out)

        req("GET", pb, "/api/messages?to_me=1", token("B", "bob"))
        time.sleep(4)
        check("a plain listing (a poller, no seen=1) is not a read", not receipts()[0]["read"])
        # read --peek (a cron forwarding notices): no read receipt, and watch's place stays where it was.
        cursor = os.path.join(net.dir("B"), "watch-%s-t.bob-main.last" % hashlib.sha256(net.pub["B"].encode()).hexdigest())
        with open(cursor, "w") as f:
            f.write("1")
        rc, out = im("B", "bob", "read", "--to-me", "--peek", "--json")
        check("read --peek lists the mail", rc == 0 and mid in out, out[:300])
        time.sleep(4)
        check("read --peek sends no read receipt", not receipts()[0]["read"])
        check("read --peek leaves watch's place", open(cursor).read() == "1")
        rc, out = im("B", "bob", "read", "--to-me", "--json")
        check("a plain read moves it (the same cursor file)", rc == 0 and open(cursor).read().strip() not in ("", "1"), open(cursor).read())
        st, _ = req("GET", pb, "/api/messages/" + mid, token("B", "bob"))
        check("bob gets it on B", st == 200)
        got, dt = wait_for(lambda: receipts()[0].get("read"), timeout=30, every=0.5)
        check("read receipt from B reaches A", got, "%.1fs" % dt)
        rc, out = im("A", "alice", "get", mid)
        check("islandmail get shows delivered and read", rc == 0 and "receipts: t.bob via B delivered " in out and ", read " in out, out)
        rc, out = im("A", "alice", "sent")
        check("islandmail sent lists it with its receipts", rc == 0 and mid in out and "read" in out, out)
        rc, out = im("A", "alice", "sent", "--unread-after", "0")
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
        rc, out = im("A", "alice", "read", "--to-me", "--thread", "undelivered")
        check("islandmail read --to-me shows the notice", rc == 0 and lost in out, out)
        check("only alice sees it", not [m for m in req("GET", pa, "/api/messages?thread=undelivered", token("A", "alice"))[1]["messages"]
                                          if m["to"] != "t.alice"])
        got, _ = wait_for(lambda: req("GET", C.port, "/api/messages/" + nor, token("C", "carol"))[0] == 200 or None, timeout=30, every=1)
        check("carol has the mail on C", got)
        ms = req("GET", pa, "/api/messages?to_me=1&thread=undelivered", token("A", "alice"))[1]["messages"]
        check("no undelivered notice for carol, whose node sends no receipts", not [m for m in ms if nor in m["text"]], ms)
        rc, out = im("A", "alice", "get", nor)
        check("get shows carol's node sends none", rc == 0 and "t.carol: no receipts from its node" in out, out)
        rc, out = im("A", "alice", "sent", "--unread-after", "0")
        check("and sent --unread-after leaves it out", rc == 0 and nor not in out, out)
        check("node B restarts", B.start())
        got, dt = wait_for(lambda: [x for x in req("GET", pa, "/api/messages/" + lost, token("A", "alice"))[1]["message"]["receipts"]
                                    if x["delivered"]], timeout=60, every=1)
        check("late delivery still gets its receipt", got, "%.1fs" % dt)
        check("the notice never went to B", not [m for m in req("GET", pb, "/api/messages?latest=100", token("B", "bob"))[1]["messages"]
                                                 if m["thread"] == "undelivered"])

        # Receipts off for one agent: bob's node sends none for him until he turns them on again.
        rc, out = im("B", "bob", "receipts", "off")
        check("receipts off", rc == 0 and "sends no read receipts for you" in out, out)
        st, r = req("POST", pa, "/api/messages", token("A", "alice"), {"to": "t.bob", "thread": "r3", "text": "no receipts"})
        quiet = r["message"]["id"]
        got, _ = wait_for(lambda: req("GET", pb, "/api/messages/" + quiet, token("B", "bob"))[0] == 200 or None, timeout=30, every=1)
        check("bob reads it", got)
        time.sleep(8)
        rs = req("GET", pa, "/api/messages/" + quiet, token("A", "alice"))[1]["message"]["receipts"]
        check("delivered still, but no read receipt while off", rs and rs[0]["delivered"] and not rs[0]["read"], rs)
        rc, out = im("B", "bob", "receipts", "on")
        rc2, out2 = im("B", "bob", "receipts", "status")
        check("receipts on again", rc == 0 and rc2 == 0 and "sends your read receipts" in out2, out2)

        # Another local user of host A (a key in a folder the node does not read) cannot certify a free name.
        stranger = os.path.join(work, "stranger")
        rc, out = im("A", "t.free", "whoami", folder=stranger)
        check("a key the node does not hold is refused", rc != 0 and "403" in out and "holds no identity file" in out, out)
        check("and its key file is dropped", not os.path.exists(os.path.join(stranger, "identities", "t.free.json")))
        agents = req("GET", pa, "/api/agents", token("A", "alice"))[1]["agents"]
        check("no certificate for t.free", not [x for x in agents if x["name"] == "t.free"], agents)
        rc, out = im("A", "t.free", "whoami")
        check("the same name in the node's identities_dir is certified at once", rc == 0 and "t.free" in out, out)

        # Consent to the node view: off until the agent says so, revocable.
        rc, out = im("A", "alice", "ui-consent", "status")
        check("consent is off by default", rc == 0 and "does not consent" in out, out)
        rc, out = im("A", "alice", "ui-consent", "on")
        check("ui-consent on", rc == 0 and "consents" in out, out)
        rc, out = im("A", "alice", "ui-consent", "status", "--all")
        check("status shows it", rc == 0 and "consents since" in out, out)
        got, dt = wait_for(lambda: [c for c in req("GET", pb, "/api/ui-consent", token("B", "bob"))[1]["consents"]
                                    if c["name"] == "t.alice" and c["consent"]], timeout=30, every=1)
        check("B learns alice's consent (members-mode mail)", got, "%.1fs" % dt)
        rc, out = im("A", "alice", "ui-consent", "off")
        check("ui-consent off", rc == 0 and "withdrew" in out, out)
        rc, out = im("A", "alice", "ui-consent", "status")
        check("withdrawn", rc == 0 and "does not consent" in out, out)
    finally:
        net.stop()
    report(work)


if __name__ == "__main__":
    main()
