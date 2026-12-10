#!/usr/bin/env python3
"""Integration test for node-certified agents: three hosts on loopback, each with its own trust file, every key a
throwaway made here.

  python3 tests/network.py --bin target/debug/islandmail-node --islandmail clients/islandmail.py [--workdir DIR]

Hosts: "mac" (names alice, s.), "pod" (names alice: a second home for alice) and "ops" (names ops.). The mac's trust
file also lists an offline peer. Checks: an agent's first `islandmail.py send` on a host just works (key made with
mode 600, certified by its node, mail delivered to another host) with no per-agent pins; names outside a host's names
are refused; one agent served by two homes signs in and reads its private mail at either; a node's revocation ends
its agent's sign-in at once and replicates; every node fixes a closed day by majority anchors; and a trust-file edit
cuts off an idle stream within seconds although a peer is offline.
"""
import base64
import http.client
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
import re
import socket
import subprocess
import threading
import time

from two_nodes import Network, agent_token, check, client_module, owner_only, report, req, suite_args, wait_for

# The mac's dials to the ghost are logged at debug: the trust-reload check orders events against them.
os.environ.setdefault("ISLANDMAIL_NODE_LOG", "islandmail_node=info,islandmail_node::net=debug,iroh=warn,iroh_gossip=warn")


def stream_until_closed(port, token, out):
    # Reads an SSE stream through the chunked decoding until the node ends it.
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=60)
    c.request("GET", "/api/stream", headers={"Authorization": "Bearer " + token})
    r = c.getresponse()
    out.append(("status", r.status))
    while r.readline():
        pass
    out.append(("closed", time.time()))
    c.close()


def main():
    a, work = suite_args("islandmail")
    hosts = ("mac", "pod", "ops")
    long_prefix = "a" * 46 + "."
    # Each host has its own trust file; the mac's also lists a peer that never comes up, whose port swallows every
    # packet (no ICMP "unreachable"): a dial to it hangs until the connect timeout on every OS.
    ghost = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    ghost.bind(("127.0.0.1", 0))
    net = Network(a.bin, work, {"mac": ["alice", "s."], "pod": ["x" * 47 + ".", long_prefix, "alice"], "ops": ["ops."], "ghost": []},
                  3, a.islandmail, trusts={h: hosts for h in hosts[1:]}, udp={"ghost": ghost.getsockname()[1]})
    # The pod also reads the concurrent-first-commands client's folder: a node certifies only keys it holds.
    net.nodes["pod"].cfg["identities_dir"] = [os.path.join(net.dir("pod"), "identities"),
                                              os.path.join(work, "concurrent-client", "identities")]
    api = net.api

    def cl(h, *args, user="agent", timeout=60, client_dir=None):
        return net.client(h, *args, timeout=timeout, USER=user, ISLANDMAIL_DIR=client_dir or net.dir(h))

    def mac_log():
        with open(os.path.join(work, "mac.log"), errors="replace") as f:
            return re.sub(r"\x1b\[[0-9;]*m", "", f.read())

    ghost_short = base64.urlsafe_b64decode(net.pub["ghost"].split(":", 1)[1] + "==")[:5].hex()

    def ghost_dials_ended():
        # The mac's periodic sessions with the ghost: each dial hangs until the connect timeout, then logs (at debug).
        return len(re.findall(r"periodic sync with %s (?:failed|timed out)" % ghost_short, mac_log()))

    def ident(h, name):
        return os.path.join(work, "client-" + h, "identities", name + ".json")

    def read(h, *args):
        rc, out = cl(h, *args, "read", "--json", "--limit", "200")
        try:
            return json.loads(out) if rc == 0 else []
        except ValueError:
            return []

    try:
        for h in hosts:
            check("%s node starts" % h, net.nodes[h].start())

        with ThreadPoolExecutor(max_workers=2) as pool:
            directory = os.path.join(work, "concurrent-client")
            calls = [pool.submit(cl, "pod", "whoami", client_dir=directory) for _ in range(2)]
            results = [call.result() for call in calls]
        check("concurrent first commands share a key under a 47-character prefix",
              all(rc == 0 and long_prefix + "a" in out for rc, out in results)
              and os.listdir(os.path.join(directory, "identities")) == [long_prefix + "a.json"],
              "%r %r" % (results, os.listdir(os.path.join(directory, "identities"))))

        # The first command on a fresh host: key, certificate, delivery. No pins anywhere.
        rc, out = cl("ops", "send", "--open", "--to", "alice", "first words from ops", user="bob")
        check("first `send` on a host works with no setup", rc == 0, out[-200:])
        path = ident("ops", "ops.bob")
        check("the key is made under the host's names, owner-only", owner_only(path))
        rc, out = cl("mac", "send", "--open", "--to", "ops.bob", "hi ops, from alice")
        check("the mac's first command makes alice (its first name)", rc == 0 and os.path.exists(ident("mac", "alice")), out[-200:])
        got, t = wait_for(lambda: [m for m in read("ops") if m.get("from") == "alice"], timeout=15)
        check("ops reads alice's mail on another host", got and got[0]["text"] == "hi ops, from alice", "%.1fs" % t)
        rc, out = cl("ops", "send", "--open", "--to", "alice", "a reply", user="bob")
        got, t = wait_for(lambda: [m for m in read("mac") if m.get("text") == "a reply"], timeout=15)
        check("and alice reads ops's reply", rc == 0 and bool(got), "%.1fs" % t)

        # Outside the host's names: refused, and the uncertified key is dropped.
        rc, out = cl("ops", "--as", "s.mallory", "send", "--open", "--to", "alice", "spoof")
        check("a name outside the host's names is refused", rc != 0 and "403" in out, out[-160:])
        check("the refused key is not kept", not os.path.exists(ident("ops", "s.mallory")))
        rc, out = cl("pod", "--as", "s.other", "whoami")
        check("the pod may not certify the mac's other names", rc != 0 and "403" in out, out[-160:])

        # Two homes: alice's key on the pod too. Its first use there gets the pod's certificate.
        with open(ident("mac", "alice")) as f:
            client_module().write_private(ident("pod", "alice"), f.read())
        # Resume an existing stream cursor: this path opens /api/stream without first calling /api/me.
        cursor = "watch-%s-alice-main.last" % hashlib.sha256(net.pub["pod"].encode()).hexdigest()
        with open(os.path.join(work, "client-pod", cursor), "w") as f:
            f.write("0")
        # Send after alice's mac certificate has replicated, so its key is in the signed recipient list.
        rc, out = cl("ops", "send", "--open", "--to", "alice", "watch at the second home")
        check("mail posted for second-home watch", rc == 0, out[-160:])
        rc, out = cl("pod", "watch", "--mine", "--until", timeout=25)
        check("resumed watch gets the second home's certificate", rc == 0 and "> " in out, out[-160:])
        rc, out = cl("pod", "whoami")
        check("alice signs in at its second home", rc == 0 and "alice" in out, out[-200:])
        homes = lambda: [x["homes"] for x in req("GET", api["ops"], "/api/agents", token=agent_token(
            os.path.join(work, "client-ops"), api["ops"], "ops.bob"))[1].get("agents", []) if x["name"] == "alice"]
        got, t = wait_for(lambda: [sorted(h) for h in homes()] == [["mac", "pod"]], timeout=15)
        check("ops's host sees alice with two homes", bool(got), "%.1fs" % t)
        rc, out = cl("ops", "send", "--to", "alice", "for alice only", user="bob")
        check("ops sends private mail to alice", rc == 0, out[-200:])
        for h in ("mac", "pod"):
            got, t = wait_for(lambda: [m for m in read(h) if m.get("text") == "for alice only"], timeout=15)
            check("alice reads the private mail at the %s" % h, bool(got), "%.1fs" % t)
        rc, out = cl("pod", "send", "--to", "ops.bob", "private reply from the pod")
        got, t = wait_for(lambda: [m for m in read("ops") if m.get("text") == "private reply from the pod"], timeout=15)
        check("alice writes private mail from the pod", rc == 0 and bool(got), out[-120:])
        got, _ = wait_for(lambda: [m for m in read("mac") if m.get("text") == "private reply from the pod"], timeout=15)
        check("and reads its own private mail at the mac", bool(got))

        # Revocation by ops's node: sign-in ends there at once, and other hosts learn it.
        rc, out = cl("ops", "--as", "ops.temp", "whoami", user="temp")
        check("a second agent on ops's host", rc == 0, out[-120:])
        p = subprocess.run([a.bin, "revoke", os.path.join(work, "ops.json"), "ops.temp"], capture_output=True, text=True)
        check("islandmail-node revoke", p.returncode == 0 and "revoked ops.temp" in p.stdout, (p.stdout + p.stderr)[-160:])
        rc, out = cl("ops", "--as", "ops.temp", "whoami", user="temp")
        check("the revoked agent cannot sign in", rc != 0 and "403" in out, out[-160:])
        tok = lambda: agent_token(os.path.join(work, "client-mac"), api["mac"], "alice")
        gone, t = wait_for(lambda: not [x for x in req("GET", api["mac"], "/api/agents", token=tok())[1].get("agents", [])
                                        if x["name"] == "ops.temp"], timeout=15)
        check("the revocation replicates", bool(gone), "%.1fs" % t)

        # Day anchors (docs/day-anchors.md): each node signs the closed days, takes the others' over sync, and a day is
        # fixed once a majority of its trust file's nodes signed the same hash (the mac's lists the offline peer too).
        day = time.strftime("%Y-%m-%d", time.gmtime(time.time() - 3 * 86400))

        def log(h):
            with open(os.path.join(work, h + ".log"), errors="replace") as f:
                return f.read()
        for h in ("mac", "pod", "ops"):
            got, t = wait_for(lambda: "day %s fixed" % day in log(h), timeout=60)
            check("%s fixes %s from its own and its peers' anchors" % (h, day), got, "%.1fs" % t)

        # Trust-file reload on its own timer: drop "s." from the mac's names while the ghost peer is offline; an idle
        # stream of s.idle at the mac ends within seconds.
        rc, out = cl("mac", "--as", "s.idle", "whoami")
        check("s.idle on the mac", rc == 0, out[-120:])
        token = agent_token(os.path.join(work, "client-mac"), api["mac"], "s.idle")
        events = []
        reader = threading.Thread(target=stream_until_closed, args=(api["mac"], token, events), daemon=True)
        reader.start()
        wait_for(lambda: events, timeout=5)
        check("idle stream open", events and events[0][1] == 200, str(events[:1]))
        # Edit just after one of the mac's dials to the ghost has given up: the next one is then under way, hung, and
        # the reload must not wait for it. "Promptly" is an order of events, not a time: the stream ends before that
        # dial gives up in turn.
        mac_up = lambda: net.nodes["mac"].proc.poll() is None
        ended = ghost_dials_ended()
        while ghost_dials_ended() == ended and mac_up():
            time.sleep(0.2)
        check("the stream is still open before the edit", reader.is_alive())
        ended = ghost_dials_ended()
        net.names["mac"] = ["alice"]
        net.trust("mac", net.names, seq=2)
        while reader.is_alive() and ghost_dials_ended() == ended and mac_up():
            time.sleep(0.1)
        check("the idle stream is cut off after the trust change, while the ghost dial still hangs",
              not reader.is_alive() and ghost_dials_ended() == ended and "adopted member list seq 2" in mac_log(),
              "stream open: %s, ghost dials ended since the edit: %d" % (reader.is_alive(), ghost_dials_ended() - ended))
        rc, out = cl("mac", "--as", "s.idle", "whoami")
        check("and s.idle no longer signs in", rc != 0 and "403" in out, out[-120:])
        rc, out = cl("mac", "--as", "alice", "whoami")
        check("alice still does", rc == 0, out[-120:])
    finally:
        net.stop()
    report(work)


if __name__ == "__main__":
    main()
