#!/usr/bin/env python3
"""Attachments between two nodes on loopback, a and b, whose trust files also list a peer whose UDP port swallows
every packet (its QUIC handshake never completes). Throwaway keys, agents certified on first use.

  python3 tests/big_files.py --bin target/release/islandmail-node --islandmail clients/islandmail.py [--workdir DIR]

Checks: an attachment posted at a (attachments travel only by periodic sync, not gossip) reaches b within a few sync
intervals although b's session with the dead peer hangs; attachments up to the one 100 MiB limit cross; one byte over
is refused.
"""
import hashlib
import json
import os
import re
import socket
import threading
import time
import urllib.error
import urllib.request

from two_nodes import Network, check, report, suite_args, wait_for

MiB = 1024 * 1024
LIMIT = 100 * MiB


def main():
    a, work = suite_args("islandmail")
    black_hole = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    black_hole.bind(("127.0.0.1", 0))
    stop = threading.Event()

    def swallow():
        black_hole.settimeout(0.5)
        while not stop.is_set():
            try:
                black_hole.recv(65536)
            except OSError:
                pass
    threading.Thread(target=swallow, daemon=True).start()
    net = Network(a.bin, work, {"a": ["alice"], "b": ["bob"], "dead": ["ghost"]}, 2, a.islandmail,
                  udp={"dead": black_hole.getsockname()[1]})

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

    def download(name):
        # The newest attachment called NAME at b, downloaded: its path, or None while it is not there.
        rc, out = cl("b", "read", "--json", "--latest", "20")
        files = [f for m in (json.loads(out) if rc == 0 else []) for f in m.get("files", []) if f["name"] == name]
        if not files:
            return None
        dest = os.path.join(work, "got-" + name)
        if os.path.exists(dest):
            os.unlink(dest)
        return cl("b", "download", files[0]["id"], "-o", dest)[0] == 0 and dest

    def send(name, path):
        rc, out = cl("a", "send", "--open", "--to", "bob", "--file", path, name)
        return rc == 0 and re.search(r"(?m)^sent \S+ to bob", out), out[-300:]

    try:
        net.start("a", "b")
        check("bob is certified at b", cl("b", "whoami")[0] == 0)

        time.sleep(5)  # b's sessions with the dead peer are under way and hanging
        for i in range(2):
            name = "note-%d.bin" % i
            check("alice sends attachment %d at a" % i, *send(name, blob(name, 200_000)))
            t0 = time.time()
            got, _ = wait_for(lambda: download(name), timeout=60, every=0.5)
            took = time.time() - t0
            check("bob gets attachment %d at b within a few sync intervals despite the dead peer" % i,
                  got and took < 12, "%.1fs" % took)
            time.sleep(8)

        for name, size in (("thirty.bin", 30 * MiB), ("just-under.bin", LIMIT - 1024), ("exactly.bin", LIMIT)):
            path = blob(name, size)
            check("alice sends %s (%d bytes) at a" % (name, size), *send(name, path))
            got, t = wait_for(lambda: download(name), timeout=180, every=3)
            check("bob downloads %s at b, byte for byte" % name, got and sha(got) == sha(path), "%.1fs" % t)
            for p in (path, got):
                if p and os.path.exists(p):
                    os.unlink(p)

        over = blob("over.bin", LIMIT + 1)
        rc, out = cl("a", "send", "--open", "--to", "bob", "--file", over, "too big")
        check("a send one byte over 100 MiB fails (the node's 413)", rc != 0 and "413" in out, out[-200:])
        with open(over, "rb") as f:
            body = f.read()
        r = urllib.request.Request("http://127.0.0.1:%d/api/files?name=over" % net.api["a"], data=body, method="POST",
                                   headers={"Authorization": "Bearer " + net.token("a"), "Content-Type": "application/octet-stream"})
        try:
            urllib.request.urlopen(r, timeout=120)
            code = 200
        except urllib.error.HTTPError as e:
            code = e.code
        except (ConnectionError, urllib.error.URLError) as e:
            code = str(e)
        check("the node refuses an upload one byte over 100 MiB (413)", code == 413, str(code))
    finally:
        stop.set()
        net.stop()
    report(work)


if __name__ == "__main__":
    main()
