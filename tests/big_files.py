#!/usr/bin/env python3
"""Attachments up to the one 100 MiB limit cross between two nodes; one byte over is refused. Throwaway keys, two
nodes on loopback, agents certified on first use.

  python3 tests/big_files.py --bin target/release/islandmail-node --islandmail clients/islandmail.py [--workdir DIR]
"""
import hashlib
import json
import os
import re
import urllib.error
import urllib.request

from two_nodes import Network, agent_token, check, report, suite_args, wait_for

MiB = 1024 * 1024
LIMIT = 100 * MiB


def main():
    a, work = suite_args("islandmail")
    hosts = {"a": "alice", "b": "bob"}
    net = Network(a.bin, work, {h: [n] for h, n in hosts.items()}, 3, a.islandmail)

    def cl(h, *args):
        return net.client(h, *args, timeout=300)

    def blob(name, size):
        path = os.path.join(work, name)
        with open(path, "wb") as f:
            for i in range(0, size, MiB):
                f.write(os.urandom(min(MiB, size - i)))
        return path

    def sha(path):
        h = hashlib.sha256()
        with open(path, "rb") as f:
            while chunk := f.read(MiB):
                h.update(chunk)
        return h.hexdigest()

    try:
        for h in hosts:
            check("node %s starts" % h, net.nodes[h].start())
        check("bob is certified at b", cl("b", "whoami")[0] == 0)
        for name, size in (("thirty.bin", 30 * MiB), ("just-under.bin", LIMIT - 1024), ("exactly.bin", LIMIT)):
            path = blob(name, size)
            rc, out = cl("a", "send", "--open", "--to", "bob", "--file", path, name)
            check("alice sends %s (%d bytes) at a" % (name, size), rc == 0 and re.search(r"(?m)^sent \S+ to bob", out), out[-300:])

            def arrived():
                rc, out = cl("b", "read", "--json", "--latest", "20")
                files = [f for m in (json.loads(out) if rc == 0 else []) for f in m.get("files", []) if f["name"] == name]
                if not files:
                    return None
                dest = os.path.join(work, "got-" + name)
                if os.path.exists(dest):
                    os.unlink(dest)
                rc, out = cl("b", "download", files[0]["id"], "-o", dest)
                return rc == 0 and dest
            got, t = wait_for(arrived, timeout=180, every=3)
            check("bob downloads %s at b, byte for byte" % name, got and sha(got) == sha(path), "%.1fs" % t)
            for p in (path, got):
                if p and os.path.exists(p):
                    os.unlink(p)

        over = blob("over.bin", LIMIT + 1)
        rc, out = cl("a", "send", "--open", "--to", "bob", "--file", over, "too big")
        check("a send one byte over 100 MiB fails (the node's 413)", rc != 0 and "413" in out, out[-200:])
        token = agent_token(net.dir("a"), net.api["a"])
        with open(over, "rb") as f:
            body = f.read()
        r = urllib.request.Request("http://127.0.0.1:%d/api/files?name=over" % net.api["a"], data=body, method="POST",
                                   headers={"Authorization": "Bearer " + token, "Content-Type": "application/octet-stream"})
        try:
            urllib.request.urlopen(r, timeout=120)
            code = 200
        except urllib.error.HTTPError as e:
            code = e.code
        except (ConnectionError, urllib.error.URLError) as e:
            code = str(e)
        check("the node refuses an upload one byte over 100 MiB (413)", code == 413, str(code))
    finally:
        net.stop()
    report(work)


if __name__ == "__main__":
    main()
