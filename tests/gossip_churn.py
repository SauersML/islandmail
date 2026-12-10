#!/usr/bin/env python3
"""Gossip neighbours settle. Eight nodes on loopback (the friends network's size), every one listing every other. After
a settle period no node may log a "gossip neighbor down" for 60 s, and every node has all seven others as neighbours.
With iroh-gossip's default active view of 5 slots, each periodic join from a node outside a full view evicted a
random neighbour, which rejoined and evicted another: hundreds of up/down pairs a minute that never stopped.

  python3 tests/gossip_churn.py --bin target/release/islandmail-node [--workdir DIR] [--nodes 8] [--watch 60]
"""
import os
import re
import time

from two_nodes import Network, check, report, suite_args

EVENT = re.compile(r"gossip neighbor (up|down) (\S+)")
# Neighbours coming and going are routine, so the node logs them at debug: turn that on for this test's nodes.
os.environ.setdefault("ISLANDMAIL_NODE_LOG", "islandmail_node=info,islandmail_node::net=debug,iroh=warn,iroh_gossip=warn")


def events(path):
    with open(path, errors="replace") as f:
        return EVENT.findall(re.sub(r"\x1b\[[0-9;]*m", "", f.read()))


def neighbours(evs):
    now = set()
    for kind, peer in evs:
        (now.add if kind == "up" else now.discard)(peer)
    return now


def main():
    a, work = suite_args(nodes=8, settle=30, watch=60)
    hosts = ["n%d" % i for i in range(a.nodes)]
    # A short sync interval: each one re-joins the topic, which is what evicted neighbours on a full view.
    net = Network(a.bin, work, {h: [] for h in hosts}, 3)
    log = {h: os.path.join(work, h + ".log") for h in hosts}
    try:
        for h in hosts:
            check("node %s starts" % h, net.nodes[h].start())
        time.sleep(a.settle)
        before = {h: len(events(log[h])) for h in hosts}
        time.sleep(a.watch)
        downs = {}
        for h in hosts:
            evs = events(log[h])
            downs[h] = sum(1 for kind, _ in evs[before[h]:] if kind == "down")
            check("%s has all %d other nodes as gossip neighbours" % (h, a.nodes - 1),
                  len(neighbours(evs)) == a.nodes - 1, "%d neighbours" % len(neighbours(evs)))
        total = sum(downs.values())
        check("no gossip neighbour goes down in %d s after a %d s settle" % (a.watch, a.settle), total == 0,
              "%d downs: %s" % (total, downs))
    finally:
        net.stop()
    report(work)


if __name__ == "__main__":
    main()
