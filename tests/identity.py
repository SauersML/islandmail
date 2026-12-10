#!/usr/bin/env python3
"""The client's identity commands (docs/identity-rotation.md), on three nodes, with a standby host (its own
ISLANDMAIL_DIR, no node) holding alice's rotation keys.

- The standby makes a rotation key (identity next) and alice at a incepts against its commitment; the witnesses
  proposed by default are the other trusted nodes, b and c.
- Rotation, standby flow: a builds the rotation (K, P) with the revealed key the standby names; the standby adds R
  (sign-rotation) and refuses a second, different rotation at the same sn; a submits it, b and c receipt it, and
  alice's client moves to the new key. Mail she then sends reaches bob at b.
- Offline-file flow: the rotation key file at hand (--rotation-key), the following one written to --next-out.
- A kill ends the key at once; a --compromised rotation brings her back.
- Recovery: the witnesses' operators vouch (identity vouch); a node that is no witness refuses; it is pending 72 h.
- Refusals: a rotation key file in the identities folder; a node behind the identity's log (rollback).

  python3 tests/identity.py --bin target/debug/islandmail-node --islandmail clients/islandmail.py [--workdir DIR]
"""
import argparse
import json
import os
import shutil
import socket
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from two_nodes import (RESULTS, Node, check, free_port, req, run, wait_for, work_directory,  # noqa: E402
                       write_private_json)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", required=True)
    ap.add_argument("--islandmail", required=True)
    ap.add_argument("--workdir", default=None)
    a = ap.parse_args()
    bin_ = os.path.abspath(a.bin)
    im = os.path.abspath(a.islandmail)
    work = work_directory(a.workdir)
    os.makedirs(os.path.join(work, "keys"))
    hosts = {"a": "alice", "b": "bob", "c": "carol"}
    seed = {h: os.path.join(work, "keys", h + ".seed") for h in hosts}
    pub = {h: run(bin_, "keygen", seed[h]) for h in hosts}
    udp = {h: free_port(socket.SOCK_DGRAM) for h in hosts}
    api = {h: free_port() for h in hosts}
    trust = {"v": 1, "network": run(bin_, "network-id"), "seq": 1, "members": [], "nodes": [
        {"name": h, "key": pub[h], "addrs": ["127.0.0.1:%d" % udp[h]], "names": [hosts[h]]} for h in hosts]}
    nodes = {}
    for h in hosts:
        path = os.path.join(work, "trust-%s.json" % h)
        with open(path, "w") as f:
            json.dump(trust, f)
        cfg = {"data_dir": os.path.join(work, "data-" + h), "identities_dir": os.path.join(work, "client-" + h, "identities"),
               "api_listen": "127.0.0.1:%d" % api[h], "iroh_port": udp[h], "node_key_file": seed[h],
               "members_file": path, "sync_secs": 2}
        nodes[h] = Node(bin_, work, h, cfg)
        # The client finds its node's config where join puts it (for the default witnesses and refused folders).
        os.makedirs(os.path.join(work, "client-" + h, "node"))
        with open(os.path.join(work, "client-" + h, "node", "config.json"), "w") as f:
            json.dump(cfg, f)
    path_env = os.path.dirname(bin_) + os.pathsep + os.environ["PATH"]

    def cl(h, *args):
        # h: a host's agent client, or "standby" (no node of its own).
        url = "http://127.0.0.1:%d" % (api[h] if h in api else free_port())
        env = dict(os.environ, ISLANDMAIL_DIR=os.path.join(work, "client-" + h), ISLANDMAIL_URL=url, PATH=path_env)
        p = subprocess.run([sys.executable, im, *args], env=env, capture_output=True, text=True, timeout=120, cwd=work)
        return p.returncode, p.stdout.strip(), p.stderr.strip()

    def state(h):
        code, body = req("GET", api[h], "/api/kel?name=alice")
        return body if code == 200 else None

    ident_path = os.path.join(work, "client-a", "identities", "alice.json")

    def ident():
        with open(ident_path) as f:
            return json.load(f)

    def hint(err):
        # identity next's line naming the key to reveal now
        line = [l for l in err.splitlines() if "--reveal" in l][-1]
        return line.split("--reveal=")[1].split()[0]

    offhost = os.path.join(work, "offhost")
    try:
        for h in hosts:
            check("node %s starts" % h, nodes[h].start())
        for h in hosts:
            check("%s is certified at %s" % (hosts[h], h), cl(h, "whoami")[0] == 0)

        rc, out, err = cl("a", "identity", "incept", "--next-out", os.path.join(work, "client-a", "identities", "n.json"))
        check("a rotation key in the identities folder is refused", rc != 0 and "must not go in" in err, err[-200:])
        check("and nothing was sent", state("a") is None)

        rc, c1, err = cl("standby", "identity", "next", "--for", "alice")
        check("the standby makes a rotation key and prints only its commitment", rc == 0 and len(c1) == 43, c1 + err)
        rc, out, err = cl("a", "identity", "incept", "--next=" + c1)
        s = state("a")
        check("alice incepts against the standby's commitment", rc == 0 and s and s["sn"] == 0, out + err)
        check("the default witnesses are the other trusted nodes",
              s and sorted(s["witnesses"]) == sorted([pub["b"], pub["c"]]) and s["tr"] == 2 and s["tv"] == 2, s and s["witnesses"])
        entry = ident().get("kel", {}).get(trust["network"], {})
        check("the identity records its log under the network", entry.get("aid") == s["aid"] and entry.get("sn") == 0, entry)
        check("no rotation key on alice's host", not os.path.isdir(os.path.join(work, "client-a", "next")))
        ok, _ = wait_for(lambda: state("b") and state("c"), timeout=30)
        check("b and c hold alice's log", ok)

        # A stray rotation key in the identities folder: not an identity for the client, refused by the node.
        stray = os.path.join(work, "client-a", "identities", "stray.json")
        write_private_json(stray, {"role": "next", "name": "alice", "seed": "00" * 32})
        rc, out, err = cl("a", "whoami")
        check("a stray rotation key file is not taken for an identity", rc == 0, err[-200:])

        def refused():
            with open(os.path.join(work, "a.log"), errors="replace") as f:
                return "holds a rotation key" in f.read()
        check("the node refuses to hold it", wait_for(refused, timeout=20)[0])
        os.unlink(stray)

        rc, out, err = cl("b", "send", "--to", "alice", "before the rotation")

        def alice_reads(text):
            rc, out, _ = cl("a", "read", "--json", "--latest", "20")
            return rc == 0 and any(m.get("text") == text for m in json.loads(out))
        check("bob's mail reaches alice", wait_for(lambda: alice_reads("before the rotation"), timeout=40, every=0.5)[0])

        # Standby flow.
        old_id = ident()["id"]
        rc, c2, err = cl("standby", "identity", "next", "--for", "alice")
        reveal = hint(err)
        unsigned = os.path.join(work, "rot1.event")
        rc, out, err = cl("a", "identity", "rotate", "--reveal=" + reveal, "--next=" + c2, "--out", unsigned)
        check("alice builds the rotation for the standby", rc == 0 and os.path.exists(unsigned), out + err)
        rc, signed, err = cl("standby", "identity", "sign-rotation", unsigned)
        check("the standby adds the rotation key's signature", rc == 0 and len(signed) > 100, err[-300:])
        rc, again, err = cl("standby", "identity", "sign-rotation", unsigned)
        check("asked again for the same event, it answers the same", rc == 0 and again == signed, err[-200:])
        other = json.loads(subprocess.run([bin_, "kel"], input=json.dumps({
            "op": "rotate", "head": state("a")["head"], "seed": os.urandom(32).hex(), "reveal": reveal, "next": c2,
            "witnesses": [pub["b"], pub["c"]]}), capture_output=True, text=True, check=True).stdout)["event"]
        rc, out, err = cl("standby", "identity", "sign-rotation", other)
        check("a second, different rotation at the same sn is refused", rc != 0 and "freeze" in err, err[-200:])
        rc, out, err = cl("a", "identity", "submit", signed, "--wait", "60")
        check("alice submits it and it stands with b's and c's receipts", rc == 0 and "rotated to" in out, out + err)
        i = ident()
        check("the identity holds the new key and keeps the old one for opening",
              i["id"] != old_id and i["previous"][0]["id"] == old_id and "pending" not in i
              and i["kel"][trust["network"]]["sn"] == 1)
        ok, _ = wait_for(lambda: all((state(h) or {}).get("signing") == i["id"] for h in hosts), timeout=30)
        check("every node follows the rotation", ok)
        check("alice still reads mail sealed to her old key", alice_reads("before the rotation"))
        rc, out, err = cl("a", "send", "--to", "bob", "rotated hello")
        check("alice writes with the new key", rc == 0, err[-200:])

        def bob_got():
            rc, out, _ = cl("b", "read", "--json", "--latest", "10")
            return rc == 0 and any(m.get("text") == "rotated hello" for m in json.loads(out))
        ok, took = wait_for(bob_got, timeout=40, every=0.5)
        check("bob reads it at b", ok, "%.1fs" % took)

        # Offline-file flow: the standby's key file is brought to alice's host for this one rotation.
        keyfile = [os.path.join(work, "client-standby", "next", f) for f in os.listdir(os.path.join(work, "client-standby", "next"))]
        keyfile = [p for p in keyfile if json.load(open(p)).get("seed")]
        check("one unspent rotation key on the standby", len(keyfile) == 1)
        next3 = os.path.join(offhost, "alice-next-3.json")
        rc, out, err = cl("a", "identity", "rotate", "--rotation-key", keyfile[0], "--next-out", next3, "--wait", "60")
        check("a rotation with the key file at hand", rc == 0 and "rotated to" in out, out + err)
        check("the used key file is spent (no seed left)", not json.load(open(keyfile[0])).get("seed"))
        rc, out, err = cl("a", "identity", "show")
        check("identity show prints the log", rc == 0 and "sn 2" in out and "live" in out, out + err)

        # Post-quantum: a rotation to a hybrid key (Ed25519 + ML-DSA-65). Tokens, certify proofs and mail then carry
        # both halves (the client signs through islandmail-node), and every node verifies both.
        next3h = os.path.join(offhost, "alice-next-3h.json")
        rc, out, err = cl("a", "identity", "rotate", "--hybrid", "--rotation-key", next3, "--next-out", next3h, "--wait", "60")
        check("alice rotates to a hybrid key", rc == 0 and "rotated to" in out and ident().get("suite") == "hyb65", out + err)
        next3 = next3h
        check("the log's key is hybrid on every node", wait_for(lambda: all((state(h) or {}).get("signing", "").startswith("hyb65:")
                                                                         for h in hosts), timeout=30)[0])
        rc, out, err = cl("a", "whoami")
        check("alice signs in with a v4h token", rc == 0, err[-300:])
        rc, out, err = cl("a", "send", "--to", "bob", "hybrid hello")
        check("alice writes with both halves", rc == 0, err[-200:])

        def bob_reads(text):
            rc, out, _ = cl("b", "read", "--json", "--latest", "20")
            return rc == 0 and any(m.get("text") == text for m in json.loads(out))
        check("bob reads it at b (the hybrid signature verified there)", wait_for(lambda: bob_reads("hybrid hello"), timeout=40, every=0.5)[0])
        i = ident()
        i["suite"] = "ed25519"
        write_private_json(ident_path, i)
        rc, out, err = cl("a", "whoami")
        check("a classical token by the hybrid key is refused", rc != 0, err[-200:])
        i["suite"] = "hyb65"
        write_private_json(ident_path, i)

        # A rolled-back node (or another node's URL) is caught.
        i = ident()
        i["kel"][trust["network"]]["sn"] = 7
        write_private_json(ident_path, i)
        rc, out, err = cl("a", "identity", "show")
        check("a node behind the identity's log is refused", rc != 0 and "rolled back" in err, err[-200:])
        i["kel"][trust["network"]]["sn"] = 3
        write_private_json(ident_path, i)

        rc, out, err = cl("a", "identity", "kill")
        check("alice kills her current key", rc == 0 and "killed" in out, out + err)
        rc, out, err = cl("a", "whoami")
        check("the killed key no longer signs in, and the client says why", rc != 0 and "its key was killed" in err, err[-300:])
        ok, _ = wait_for(lambda: (state("b") or {}).get("signing", "x") is None, timeout=30)
        check("b has the kill", ok)
        rc, out, err = cl("a", "identity", "rotate", "--rotation-key", next3, "--next-out", os.path.join(offhost, "n4.json"),
                          "--compromised", "--wait", "60")
        check("a compromised rotation brings alice back", rc == 0 and "rotated to" in out, out + err)
        check("alice signs in again with the newest key", cl("a", "whoami")[0] == 0)

        time.sleep(12)  # past alice's readers baseline (taken after the first trust sync; what precedes it is not news)
        # Recovery: alice lost both keys. Her new key, vouched by b's and c's operators, takes effect in 72 hours.
        rec_file = os.path.join(work, "rec.event")
        rc, out, err = cl("a", "identity", "recover", "--out", rec_file, "--next-out", os.path.join(offhost, "n5.json"))
        check("alice builds a recovery for her witnesses' operators", rc == 0 and os.path.exists(rec_file), out + err)
        rc, out, err = cl("a", "identity", "vouch", rec_file, "--config", os.path.join(work, "client-a", "node", "config.json"))
        check("a node that is not a witness does not vouch", rc != 0 and "not one of" in err, err[-200:])
        for h in ("b", "c"):
            rc, out, err = cl(h, "identity", "vouch", rec_file, "--config", os.path.join(work, "client-%s" % h, "node", "config.json"))
            check("%s's operator vouches" % h, rc == 0 and "vouched" in out, out + err)
        ok, _ = wait_for(lambda: (state("a") or {}).get("pending_recovery"), timeout=30)
        check("alice's node sees the recovery pending for 72 hours", ok, state("a") and state("a").get("pending_recovery"))
        rc, out, err = cl("a", "identity", "show")
        check("identity show says when it takes effect", rc == 0 and "takes effect" in out, out + err)

        def told():
            rc, out, _ = cl("a", "read", "--json", "--latest", "20")
            return rc == 0 and any(m.get("thread") == "readers" and "recovery" in m.get("text", "") for m in json.loads(out))
        check("alice's node tells her, while she can still stop it with her rotation key", wait_for(told, timeout=60, every=1)[0])
    finally:
        for n in nodes.values():
            n.stop()
    failed = [r for r in RESULTS if not r[1]]
    print("\n%d checks, %d failed; logs in %s" % (len(RESULTS), len(failed), work))
    if not failed:
        shutil.rmtree(work, ignore_errors=True)
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
