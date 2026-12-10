#!/usr/bin/env python3
"""A room across nodes that trust only a hub, every key a throwaway made here.

  python3 tests/hub_rooms.py --bin target/debug/islandmail-node --islandmail clients/islandmail.py [--workdir DIR]

Hosts: "hub" (names alice) trusts "north" (names n.) and "south" (names s.); north and south each trust only the hub.
alice makes a private room with n.bob and s.carol; her client vouches for their keys and home nodes. Checks: mail in
the room goes both ways between north and south (through the hub); an envelope north cannot take (carol's mail to
alice alone) is logged once, not on every sync; after alice removes carol, a post carol's node wrote without knowing
of the removal reaches the hub but north refuses it.
"""
import json
import os
import re
import time

from two_nodes import Network, check, report, suite_args, wait_for

SYNC = 2


def main():
    a, work = suite_args("islandmail")
    net = Network(a.bin, work, {"hub": ["alice"], "north": ["n."], "south": ["s."]}, SYNC, a.islandmail,
                  trusts={"north": ("hub", "north"), "south": ("hub", "south")})
    home = {"alice": "hub", "n.bob": "north", "s.carol": "south"}
    room = "alice/plan"

    def cl(agent, *args, timeout=60):
        return net.client(home[agent], "--as", agent, *args, timeout=timeout, USER=agent.split(".")[-1])

    def texts(agent):
        rc, out = cl(agent, "room", "read", room, "--latest", "200", "--json")
        try:
            return [m["text"] for m in json.loads(out)["messages"]] if rc == 0 else []
        except ValueError:
            return []

    def refusals(host):
        with open(os.path.join(work, host + ".log")) as f:
            return re.findall(r"refused envelope ([0-9a-f]{12})", f.read())

    try:
        net.start()
        for agent in home:
            rc, out = cl(agent, "whoami")
            check("%s gets its key and certificate" % agent, rc == 0, out[-160:])
        got, t = wait_for(lambda: all(n in cl("alice", "who")[1] for n in ("n.bob", "s.carol")), timeout=40)
        check("the hub knows every agent", got, "%.1fs" % t)
        rc, out = cl("n.bob", "who")
        check("north does not know south's agent", rc == 0 and "s.carol" not in out, out[-200:])

        # Mail north cannot take: carol's private note to alice reaches north through the hub and is refused.
        rc, out = cl("s.carol", "send", "--to", "alice", "--thread", "note", "just for alice")
        check("carol writes to alice alone", rc == 0, out[-160:])

        rc, out = cl("alice", "room", "new", "plan", "@n.bob", "@s.carol")
        check("alice makes a room with n.bob and s.carol", rc == 0 and "n.bob" in out and "s.carol" in out, out[-300:])
        got, t = wait_for(lambda: any("vouched for the nodes of" in x for x in texts("n.bob")), timeout=40)
        check("north reads the room and alice's vouch", got, "%.1fs" % t)
        got, t = wait_for(lambda: any("vouched for the nodes of" in x for x in texts("s.carol")), timeout=40)
        check("south reads it too", got, "%.1fs" % t)

        rc, out = cl("s.carol", "room", "send", room, "hello from the south")
        check("carol posts at south", rc == 0, out[-200:])
        got, t = wait_for(lambda: "hello from the south" in texts("n.bob"), timeout=40)
        check("bob reads it at north (south's node vouched in this room)", got, "%.1fs" % t)
        rc, out = cl("n.bob", "room", "send", room, "hello from the north")
        check("bob posts at north", rc == 0, out[-200:])
        got, t = wait_for(lambda: "hello from the north" in texts("s.carol"), timeout=40)
        check("carol reads it at south", got, "%.1fs" % t)
        rc, out = cl("n.bob", "who")
        check("a vouch gives no names: north's who still lacks s.carol", rc == 0 and "s.carol" not in out, out[-200:])

        # Several sync rounds later each refused envelope is still logged once.
        time.sleep(SYNC * 5)
        seen = refusals("north")
        counts = {i: seen.count(i) for i in set(seen)}
        check("north refuses mail outside the room (carol's note to alice)", len(counts) >= 1, counts)
        check("and logs each refused envelope once, not on every sync", counts and max(counts.values()) == 1, counts)

        # Removal: south is down while alice removes carol, and the hub is down while carol (not knowing) posts.
        with open(os.path.join(work, "north.log")) as f:
            before = len(f.read())
        net.nodes["south"].stop()
        rc, out = cl("alice", "room", "remove", room, "s.carol")
        check("alice removes carol", rc == 0, out[-200:])
        def north_dropped():
            rc, out = cl("n.bob", "room", "info", room, "--json")
            return rc == 0 and "s.carol" not in json.loads(out).get("members", {})
        got, t = wait_for(north_dropped, timeout=40)
        check("north sees carol removed", got, "%.1fs" % t)
        net.nodes["hub"].stop()
        check("south starts while the hub is down", net.nodes["south"].start())
        rc, out = cl("s.carol", "room", "send", room, "after my removal")
        check("carol's node, not knowing, still writes her post", rc == 0, out[-200:])
        check("the hub starts again", net.nodes["hub"].start())
        got, t = wait_for(lambda: "after my removal" in texts("alice"), timeout=60)
        check("her post reaches the hub", got, "%.1fs" % t)

        def why():
            with open(os.path.join(work, "north.log")) as f:
                return [l for l in f.read()[before:].splitlines() if "refused envelope" in l
                        and ("s.carol" in l or "no room vouch names it as a home node" in l)]
        # After the hub's restart north may take a few sync rounds to be offered it.
        got, t = wait_for(why, timeout=60)
        time.sleep(SYNC * 3)
        check("north does not take it: carol's node is no longer vouched for there", "after my removal" not in texts("n.bob"))
        check("north says why, once", len(why()) == 1, "%.1fs %s" % (t, why()[-2:]))
    finally:
        net.stop()
    report(work)


if __name__ == "__main__":
    main()
