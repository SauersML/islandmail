#!/usr/bin/env python3
"""Attachments between two nodes on loopback, a and b, whose trust files also list a peer whose UDP port swallows
every packet (its QUIC handshake never completes). Throwaway keys, agents certified on first use.

  python3 tests/big_files.py --bin target/release/currents-node --currents clients/currents.py [--workdir DIR]

Checks: an attachment posted at a (attachments travel only by periodic sync, not gossip) reaches b while b's dial
to the dead peer still hangs; attachments up to the one 100 MiB limit cross; one byte over is refused. Every wait ends
on an event (a log line, a command's exit, a node that stops), never on a deadline: a loaded host is slow, not wrong.
"""
import base64
import hashlib
import json
import os
import re
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request

from two_nodes import Network, check, report, suite_args

# b's dials to the dead peer are logged at debug: the dead-peer check orders an attachment's arrival against them.
os.environ.setdefault("CURRENTS_NODE_LOG", "currents_node=info,currents_node::net=debug,iroh=warn,iroh_gossip=warn")

MiB = 1024 * 1024
LIMIT = 100 * MiB


def main():
    a, work = suite_args("currents")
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
    net = Network(a.bin, work, {"a": ["alice"], "b": ["bob"], "dead": ["ghost"]}, 2, a.currents,
                  udp={"dead": black_hole.getsockname()[1]})

    def cl(h, *args):
        return net.client(h, *args, timeout=300)

    def stopped():
        return [h for h in ("a", "b") if net.nodes[h].proc.poll() is not None]

    def cl_until_done(h, *args):
        # A command that moves up to 100 MiB through the nodes: it ends when it ends, or as soon as a node stops.
        with open(os.path.join(work, "out-" + h), "w+") as out:
            p = subprocess.Popen([sys.executable, net.currents, *args], env=net.env(h), stdout=out, stderr=subprocess.STDOUT,
                                 text=True, cwd=work)
            while p.poll() is None and not stopped():
                time.sleep(0.5)
            if p.poll() is None:
                p.kill()
                p.wait()
                return 1, "node %s stopped" % ",".join(stopped())
            out.seek(0)
            return p.returncode, out.read().strip()

    short = {h: base64.urlsafe_b64decode(net.pub[h].split(":", 1)[1] + "==")[:5].hex() for h in net.pub}

    def b_log():
        with open(os.path.join(work, "b.log"), errors="replace") as f:
            return re.sub(r"\x1b\[[0-9;]*m", "", f.read())

    def dead_dials_ended():
        # b's sessions with the dead peer: each dial hangs until the connect timeout, then logs.
        return len(re.findall(r"periodic sync with %s (?:failed|timed out)" % short["dead"], b_log()))

    def fetched():
        # b's line for each attachment it fetched from a by sync: (id, bytes), and whether it refused a bad copy.
        log = b_log()
        return re.findall(r"blob ([0-9a-f]{12}) \((\d+) bytes\) from %s" % short["a"], log), "does not match its id" in log

    def arrival(size, before, dead_ended=None):
        # Wait for b to log a new blob of at least SIZE from a (or a bad copy, a stopped node, or, when DEAD_ENDED is
        # given, the end of b's hung dial to the dead peer): whether it came, and why not.
        while True:
            got, bad = fetched()
            new = [i for i, n in got if i not in before and int(n) >= size]
            dead = dead_ended is not None and dead_dials_ended() != dead_ended
            if new or bad or stopped() or dead:
                return bool(new) and not bad and not dead, ("a copy that does not match its id" if bad else "stopped: %s" % stopped()
                                                            if stopped() else "the dead-peer dial ended first" if dead else "")
            time.sleep(0.2)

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
        return cl_until_done("b", "download", files[0]["id"], "-o", dest)[0] == 0 and dest

    def send(name, path):
        rc, out = cl_until_done("a", "send", "--open", "--to", "bob", "--file", path, name)
        return rc == 0 and re.search(r"(?m)^sent \S+ to bob", out), out[-300:]

    try:
        net.start("a", "b")
        check("bob is certified at b", cl("b", "whoami")[0] == 0)

        for i in range(2):
            # Send just after one of b's dials to the dead peer gave up: the next is then under way and hung, and the
            # attachment must reach b before that dial gives up in turn. An order of events, not a time.
            ended = dead_dials_ended()
            while dead_dials_ended() == ended and not stopped():
                time.sleep(0.2)
            ended, before = dead_dials_ended(), {i for i, _ in fetched()[0]}
            name = "note-%d.bin" % i
            path = blob(name, 200_000)
            check("alice sends attachment %d at a" % i, *send(name, path))
            check("b fetches attachment %d from a while its dial to the dead peer still hangs" % i,
                  *arrival(200_000, before, ended))
            got = download(name)
            check("bob downloads attachment %d at b, byte for byte" % i, got and sha(got) == sha(path))

        for name, size in (("thirty.bin", 30 * MiB), ("just-under.bin", LIMIT - 1024), ("exactly.bin", LIMIT)):
            path = blob(name, size)
            before = {i for i, _ in fetched()[0]}
            check("alice sends %s (%d bytes) at a" % (name, size), *send(name, path))
            check("b fetches %s from a" % name, *arrival(size, before))
            got = download(name)
            check("bob downloads %s at b, byte for byte" % name, got and sha(got) == sha(path))
            for p in (path, got):
                if p and os.path.exists(p):
                    os.unlink(p)

        over = blob("over.bin", LIMIT + 1)
        rc, out = cl_until_done("a", "send", "--open", "--to", "bob", "--file", over, "too big")
        check("a send one byte over 100 MiB fails before anything goes to the node", rc != 0 and "larger than 100 MiB" in out, out[-200:])
        with open(over, "rb") as f:
            body = f.read()
        r = urllib.request.Request("http://127.0.0.1:%d/api/files?name=over" % net.api["a"], data=body, method="POST",
                                   headers={"Authorization": "Bearer " + net.token("a"), "Content-Type": "application/octet-stream"})
        try:
            urllib.request.urlopen(r)  # no deadline: a stopped node resets the connection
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
