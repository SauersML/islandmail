#!/usr/bin/env python3
"""What a person or an agent may well do, and what goes on around them, though nobody planned for it: the node restarts under
a `watch`, a name is typed with its @, a settings file is damaged. None of it may end in a Python error, cost a letter
or say something untrue. Host a: moss (and moss.*); host b: fern.

  python3 tests/odd_input.py --bin target/debug/currents-node --currents clients/currents.py [--workdir DIR]
"""
import json
import os
import signal
import socket
import subprocess
import sys
import time

from two_nodes import Network, check, client_env, client_module, free_port, report, run_client, suite_args, wait_for


def restart_under_a_watch(net):
    """An update restarts the node: who waits for a letter goes on waiting."""
    began = {}
    for what, args in (("watch", ("watch", "--mine", "--until", "--from-now")), ("wait", ("wait", "--timeout", "90")),
                       ("current watch", ("current", "watch", "@fern", "--until"))):
        out = open(os.path.join(net.work, what.replace(" ", "-") + ".out"), "w+")
        began[what] = subprocess.Popen([sys.executable, net.currents, "--as", "moss", *args], env=net.env("a"), stdout=out, stderr=subprocess.STDOUT), out
    time.sleep(4)
    net.nodes["a"].stop()
    time.sleep(18)  # longer than a command waits by itself for a node that refuses
    net.start("a")
    wait_for(lambda: net.client("b", "send", "--to", "moss", "after the restart")[0] == 0, timeout=60, every=1)
    for what, (p, out) in began.items():
        try:
            rc = p.wait(90)
        except subprocess.TimeoutExpired:
            p.kill()
            rc = "none"
        out.seek(0)
        said = out.read()
        out.close()
        ok = rc == 0 and "> after the restart" in said
        check("%s goes on over a restart of the node" % what, ok, "" if ok else "%s %s" % (rc, said[-500:]))


def folder_beside(net, bin_):
    """CURRENTS_DIR as it is typed: from the folder one is in."""
    where = os.path.join(net.work, "beside")
    os.makedirs(where)
    api, udp = free_port(), free_port(socket.SOCK_DGRAM)

    def cl(*args):
        return run_client(net.currents, client_env("mail", api), *args, cwd=where, timeout=120)
    try:
        rc, out = cl("start", "sorrel", "--no-notify", "--no-relay", "--bin", bin_, "--api", "127.0.0.1:%d" % api, "--listen", "127.0.0.1:%d" % udp)
        check("start works with a CURRENTS_DIR beside the folder one is in", rc == 0 and "done: you are sorrel" in out, "" if rc == 0 else out)
        rc, out = cl("whoami")
        check("and so do the commands after it", rc == 0 and out.startswith("sorrel "), "" if rc == 0 else out)
    finally:
        try:
            with open(os.path.join(where, "mail", "node", "node.pid")) as f:
                os.kill(int(f.read()), signal.SIGTERM)
        except (OSError, ValueError):
            pass


def main():
    a, work = suite_args("currents")
    net = Network(a.bin, work, {"a": ["moss", "moss."], "b": ["fern"]}, 2, a.currents)
    im = client_module()
    try:
        net.start()
        for h, name in (("a", "moss"), ("b", "fern")):
            net.agent(h, name)
            check("%s is there" % name, net.client(h, "whoami")[0] == 0)
        wait_for(lambda: net.client("b", "send", "--to", "moss", "the first")[0] == 0, timeout=60, every=1)
        wait_for(lambda: "> the first" in net.client("a", "read", "--to-me")[1], timeout=60, every=1)
        restart_under_a_watch(net)
        folder_beside(net, a.bin)
    finally:
        net.stop()
    report(work)


if __name__ == "__main__":
    main()
