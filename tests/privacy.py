#!/usr/bin/env python3
"""Sealed metadata between three nodes. alice (at a) writes private mail to bob (at b) in a thread with a telling
name; node c, a trusted member outside that message's audience, syncs and keeps it, but its store holds no sender,
recipient, thread or text for it and the stored envelope names none of them. Members mail stays readable at c.
Envelope sizes fall on the padding buckets.

  python3 tests/privacy.py --bin target/release/islandmail-node --islandmail clients/islandmail.py [--workdir DIR]
"""
import argparse
import base64
import json
import os
import re
import shutil
import socket
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from two_nodes import RESULTS, Node, check, free_port, run, wait_for, work_directory  # noqa: E402

BUCKETS = [1 << 10, 4 << 10, 16 << 10, 64 << 10]


def padded(n):
    return n in BUCKETS or (n > BUCKETS[-1] and n % (64 << 10) == 0)


def strip_random(v):
    # The envelope with every long base64-looking string blanked.
    if isinstance(v, dict):
        return {k: strip_random(x) for k, x in v.items()}
    if isinstance(v, list):
        return [strip_random(x) for x in v]
    if isinstance(v, str) and re.fullmatch(r"[A-Za-z0-9_\-+/=:.]{16,}", v):
        return ""
    return v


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
        nodes[h] = Node(bin_, work, h, {"data_dir": os.path.join(work, "data-" + h), "identities_dir": os.path.join(work, "client-" + h, "identities"),
                  "api_listen": "127.0.0.1:%d" % api[h],
                                        "iroh_port": udp[h], "node_key_file": seed[h], "members_file": path, "sync_secs": 2})

    def cl(h, *args):
        env = dict(os.environ, ISLANDMAIL_DIR=os.path.join(work, "client-" + h), ISLANDMAIL_URL="http://127.0.0.1:%d" % api[h])
        p = subprocess.run([sys.executable, im, *args], env=env, capture_output=True, text=True, timeout=120, cwd=work)
        return p.returncode, (p.stdout + p.stderr).strip()

    def rows(h, q="SELECT sender, recipient, thread, mode, text, env FROM messages"):
        # The store is encrypted at rest; the node reads it under its store key.
        p = subprocess.run([bin_, "query", os.path.join(work, h + ".json"), q], capture_output=True, text=True, timeout=60)
        if p.returncode != 0:
            raise RuntimeError("query at %s: %s" % (h, p.stderr.strip()))
        return [json.loads(line) for line in p.stdout.splitlines() if line.strip()]

    def texts(h):
        rc, out = cl(h, "read", "--json", "--latest", "20")
        return [m.get("text") for m in json.loads(out)] if rc == 0 else []

    try:
        for h in hosts:
            check("node %s starts" % h, nodes[h].start())
        for h in hosts:
            check("%s is certified at %s" % (hosts[h], h), cl(h, "whoami")[0] == 0)
        # Certificates replicate first, so alice's node knows bob's key.
        got, _ = wait_for(lambda: cl("a", "send", "--to", "bob", "--thread", "merger-talks",
                                     "the quiet words")[0] == 0 or None, timeout=30, every=1)
        check("alice sends private mail to bob", got)
        check("alice sends members mail", cl("a", "send", "--open", "--to", "all", "--thread", "lunch", "hello everyone")[0] == 0)
        got, _ = wait_for(lambda: "the quiet words" in texts("b") or None, timeout=30)
        check("bob reads it at b", got)
        got, _ = wait_for(lambda: len(rows("c")) >= 2 or None, timeout=30)
        check("c holds both envelopes", got)
        with open(os.path.join(work, "data-c", "mail.sqlite"), "rb") as f:
            check("c's store is encrypted at rest (no SQLite header in the clear)", not f.read(16).startswith(b"SQLite format 3"))
        got, _ = wait_for(lambda: "hello everyone" in texts("c") or None, timeout=30)
        check("carol reads the members mail at c", got)
        check("carol does not see the private mail", "the quiet words" not in texts("c"))
        # bob's node sends alice delivered and read receipts (bob read it), themselves private mail that c holds sealed.
        wait_for(lambda: sum(r[3] == "sealed" for r in rows("c")) >= 3 or None, timeout=30)
        sealed = [r for r in rows("c") if r[3] == "sealed"]
        check("c keeps the private mail and its two receipts as sealed rows", len(sealed) == 3, str([r[:5] for r in rows("c")]))
        for sender, recipient, thread, _, text, env in sealed:
            check("the sealed row has no sender, recipient, thread or text", (sender, recipient, thread, text) == ("", "", "", None))
            # Field names and plain strings only: base64 (ciphertext, keys, signatures) spells "bob" now and then.
            plain = json.dumps(strip_random(json.loads(env)))
            leaks = [w for w in ("alice", "bob", "merger", "quiet", "private", "receipt", '"to"', '"from"', '"thread"') if w in plain]
            check("the stored envelope names none of them", not leaks, str(leaks))
            e = json.loads(env)
            ct = base64.urlsafe_b64decode(e["ciphertext"] + "=" * (-len(e["ciphertext"]) % 4))
            check("its ciphertext is a padding bucket", padded(len(ct) - 40), str(len(ct)))
            check("its slots are a power of two", len(e["keys"]) >= 2 and len(e["keys"]) & (len(e["keys"]) - 1) == 0)
        # c may have both receipts a moment before a does (under load): wait for a's copies too.
        a_receipts = lambda: {r[0] for r in rows("a", "SELECT env_id FROM messages WHERE kind = 'receipt'")}
        wait_for(lambda: len(a_receipts()) >= 2 or None, timeout=30)
        receipts = a_receipts()
        check("alice's node holds bob's two receipts", len(receipts) == 2, str(receipts))
        # Envelopes only: the node's own readers notices (day 'local') are not sealed mail.
        envs = rows("c", "SELECT env_id, env FROM messages WHERE day != 'local'")
        sizes = {len(json.loads(r[1])["ciphertext"]) for r in envs if r[0] not in receipts}
        check("a short and a shorter message have the same size", len(sizes) == 1, str(sizes))
        log = open(os.path.join(work, "c.log")).read() if os.path.exists(os.path.join(work, "c.log")) else ""
        check("c's log does not show the private thread", "merger" not in log)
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
