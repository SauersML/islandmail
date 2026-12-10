#!/usr/bin/env python3
"""An unreachable peer does not delay sync with a live one. Nodes a and b on loopback, plus a listed peer whose UDP
port swallows every packet (its QUIC handshake never completes). An attachment posted at a (attachments travel only
by periodic sync, not gossip) must reach b within a few sync intervals although b's session with the dead peer hangs.

  python3 tests/sync_peers.py --bin target/release/islandmail-node --islandmail clients/islandmail.py [--workdir DIR]
"""
import json
import os
import re
import socket
import threading
import time

from two_nodes import Network, check, report, suite_args, wait_for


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
        return net.client(h, *args, timeout=120)

    try:
        for h in ("a", "b"):
            check("node %s starts" % h, net.nodes[h].start())
        check("bob is certified at b", cl("b", "whoami")[0] == 0)
        time.sleep(5)  # b's sessions with the dead peer are under way and hanging
        path = os.path.join(work, "note.bin")
        with open(path, "wb") as f:
            f.write(os.urandom(200_000))
        for i in range(2):
            rc, out = cl("a", "send", "--open", "--to", "bob", "--file", path, "attachment %d" % i)
            check("alice sends attachment %d at a" % i, rc == 0 and re.search(r"(?m)^sent \S+ to bob", out), out[-200:])
            t0 = time.time()

            def arrived():
                rc, out = cl("b", "read", "--json", "--latest", "5")
                files = [f for m in (json.loads(out) if rc == 0 else []) if m.get("text") == "attachment %d" % i
                         for f in m.get("files", [])]
                if not files:
                    return None
                dest = os.path.join(work, "got-%d" % i)
                return cl("b", "download", files[0]["id"], "-o", dest)[0] == 0
            got, _ = wait_for(arrived, timeout=60, every=0.5)
            took = time.time() - t0
            check("bob gets attachment %d at b within a few sync intervals despite the dead peer" % i,
                  got and took < 12, "%.1fs" % took)
            time.sleep(8)
    finally:
        stop.set()
        net.stop()
    report(work)


if __name__ == "__main__":
    main()
