#!/usr/bin/env python3
"""Two-node integration test for islandmail-node. Run on a Linux box with the release binary built:

  python3 tests/two_nodes.py --bin target/debug/islandmail-node --islandmail /path/to/islandmail.py [--workdir DIR]

Everything is throwaway: node keys and agent identities in --workdir.
Needs `websockets` (pip) for the MCPL check; skipped if missing.
"""
import argparse
import http.client
import json
import os
import random
import re
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request

RESULTS = []


_CLIENT = []


def client_module():
    # clients/islandmail.py as a module: its owner-only file helpers work on every platform.
    if not _CLIENT:
        import importlib.util
        spec = importlib.util.spec_from_file_location(
            "islandmail", os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "clients", "islandmail.py"))
        im = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(im)
        _CLIENT.append(im)
    return _CLIENT[0]


def agent_token(client_dir, port, name=None, ttl=600):
    # A single-use agent token for NAME's identity in CLIENT_DIR (the only one when None), for the node at PORT.
    folder = os.path.join(client_dir, "identities")
    name = name or [f[:-5] for f in os.listdir(folder) if f.endswith(".json")][0]
    with open(os.path.join(folder, name + ".json")) as f:
        ident = json.load(f)
    with urllib.request.urlopen("http://127.0.0.1:%d/api/node" % port, timeout=10) as r:
        key = json.load(r)["node"]
    return client_module().agent_token(ident, key, ttl)


def owner_only(path):
    # Mode 600 on POSIX; on Windows a protected access list with only this user.
    if not os.path.exists(path):
        return False
    if os.name != "nt":
        return stat.S_IMODE(os.stat(path).st_mode) == 0o600
    fd = os.open(path, os.O_RDONLY)
    try:
        return client_module().others_with_access(fd) is None
    finally:
        os.close(fd)


def write_private_json(path, obj):
    # Owner-only on every platform (mode 600, or a Windows access list with only this user), as the client writes it.
    client_module().write_private(path, json.dumps(obj))


def check(name, ok, detail=""):
    RESULTS.append((name, bool(ok), detail))
    print("%s %s %s" % ("PASS" if ok else "FAIL", name, detail), flush=True)
    return ok


_TEMP = set()


def work_directory(path):
    if not path:
        path = tempfile.mkdtemp(prefix="islandmail-")
        _TEMP.add(path)
        return path
    path = os.path.abspath(path)
    os.makedirs(path, mode=0o700, exist_ok=False)
    return path


_CLAIMS = []


def free_port(kind=socket.SOCK_STREAM):
    # A port for a node to bind later, at the address the node uses (API: TCP on loopback; QUIC: UDP on all). Never a
    # port 0 number: those come from the OS's ephemeral range (Linux 32768+, macOS and Windows 49152+), which every
    # outgoing connection and each node's IPv6 socket draw from, so one could take it before the node binds it. Below
    # that range, the only other binders are concurrent test runs: this process holds the number in the other
    # protocol for its whole life, and a run claims a number only when both protocols bind.
    other = socket.SOCK_DGRAM if kind == socket.SOCK_STREAM else socket.SOCK_STREAM
    while True:
        p = random.randrange(20000, 32768)
        socks = [socket.socket(socket.AF_INET, t) for t in (kind, other)]
        try:
            for s in socks:
                s.bind(("127.0.0.1" if s.type == socket.SOCK_STREAM else "", p))
        except OSError:
            for s in socks:
                s.close()
            continue
        socks[0].close()
        _CLAIMS.append(socks[1])
        return p


def run(bin_, *args):
    return subprocess.run([bin_, *args], check=True, capture_output=True, text=True).stdout.strip()


def req(method, port, path, token=None, body=None, timeout=10):
    h = {}
    data = None
    if token:
        h["Authorization"] = "Bearer " + token
    if body is not None:
        data = json.dumps(body).encode()
        h["Content-Type"] = "application/json"
    req = urllib.request.Request("http://127.0.0.1:%d%s" % (port, path), data=data, headers=h, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


def wait_for(fn, timeout=20, every=0.2):
    t0 = time.time()
    while time.time() - t0 < timeout:
        v = fn()
        if v:
            return v, time.time() - t0
        time.sleep(every)
    return None, time.time() - t0


class Node:
    def __init__(self, bin_, work, name, cfg):
        self.bin, self.work, self.name, self.cfg = bin_, work, name, cfg
        self.proc = None
        self.port = int(cfg["api_listen"].split(":")[1])

    def start(self):
        path = os.path.join(self.work, self.name + ".json")
        with open(path, "w") as f:
            json.dump(self.cfg, f, indent=1)
        log = open(os.path.join(self.work, self.name + ".log"), "a")
        self.proc = subprocess.Popen([self.bin, "run", path], stdout=log, stderr=subprocess.STDOUT,
                                     env=dict(os.environ, RUST_LOG=os.environ.get("ISLANDMAIL_NODE_LOG", "islandmail_node=info,iroh=warn,iroh_gossip=warn")))
        ok, _ = wait_for(lambda: self._up(), timeout=30)
        return ok

    def _up(self):
        # Up = this process answers HTTP. A TCP connect alone is not enough: the API port is bound (and accepts
        # connections into its backlog) before the QUIC endpoint, so a node that then fails to bind its UDP port and
        # exits looked started, and its peers' tests failed later for no visible reason.
        if self.proc.poll() is not None:
            return False
        try:
            with urllib.request.urlopen("http://127.0.0.1:%d/api/node" % self.port, timeout=2) as r:
                return r.status == 200 and self.proc.poll() is None
        except (OSError, ValueError):
            return False

    def stop(self):
        if self.proc:
            self.proc.terminate()
            try:
                self.proc.wait(10)
            except subprocess.TimeoutExpired:
                self.proc.kill()
            self.proc = None


def suite_args(*paths, **numbers):
    # A suite's command line: --bin, --workdir, the required PATHS (made absolute) and integer options with their
    # defaults. Returns the arguments and the work folder.
    ap = argparse.ArgumentParser()
    ap.add_argument("--workdir")
    for name in ("bin",) + paths:
        ap.add_argument("--" + name.replace("_", "-"), required=True, type=os.path.abspath)
    for name, default in numbers.items():
        ap.add_argument("--" + name, type=int, default=default)
    a = ap.parse_args()
    return a, work_directory(a.workdir)


def report(work):
    # The summary and the exit code. A passing run removes its own temporary folder; a --workdir the caller named stays.
    failed = [r for r in RESULTS if not r[1]]
    print("\n%d checks, %d failed; logs in %s" % (len(RESULTS), len(failed), work))
    if not failed and work in _TEMP:
        shutil.rmtree(work, ignore_errors=True)
    sys.exit(1 if failed else 0)


def client_env(client_dir, port, **extra):
    return {**os.environ, "ISLANDMAIL_DIR": client_dir, "ISLANDMAIL_URL": "http://127.0.0.1:%d" % port, **extra}


def run_client(script, env, *args, timeout=60, **kw):
    # The client SCRIPT with ENV: its exit code and its stdout and stderr together.
    p = subprocess.run([sys.executable, script, *args], env=env, capture_output=True, text=True, timeout=timeout, **kw)
    return p.returncode, (p.stdout + p.stderr).strip()


class Network:
    """Throwaway nodes on loopback, one per host in NAMES (host -> the agent names it holds). Host H has keys/H.seed,
    data-H, the client folder client-H and trust-H.json listing TRUSTS[H] (every host by default). UDP gives a host a
    port of the caller's (a peer that never answers); BINS a host another build; CFG a host more config."""

    def __init__(self, bin_, work, names, sync_secs, islandmail=None, trusts=None, udp=None, bins=None, cfg=None):
        os.makedirs(os.path.join(work, "keys"))
        bins = {h: (bins or {}).get(h, bin_) for h in names}
        self.work, self.names, self.islandmail = work, names, islandmail
        self.seed = {h: os.path.join(work, "keys", h + ".seed") for h in names}
        self.pub = {h: run(bins[h], "keygen", self.seed[h]) for h in names}
        self.udp = {h: (udp or {}).get(h) or free_port(socket.SOCK_DGRAM) for h in names}
        self.api = {h: free_port() for h in names}
        self.id = run(bin_, "network-id")
        self.nodes = {h: Node(bins[h], work, h, {
            "data_dir": os.path.join(work, "data-" + h), "identities_dir": os.path.join(self.dir(h), "identities"),
            "api_listen": "127.0.0.1:%d" % self.api[h], "iroh_port": self.udp[h], "node_key_file": self.seed[h],
            "members_file": self.trust(h, (trusts or {}).get(h, names)), "sync_secs": sync_secs,
            **(cfg or {}).get(h, {})}) for h in names}

    def trust(self, h, trusted, seq=1):
        # (Re)writes H's trust file in one step, as a node may read it at any time.
        path = os.path.join(self.work, "trust-%s.json" % h)
        with open(path + ".tmp", "w") as f:
            json.dump({"v": 1, "network": self.id, "seq": seq, "members": [], "nodes": [
                {"name": n, "key": self.pub[n], "addrs": ["127.0.0.1:%d" % self.udp[n]], "names": self.names[n]}
                for n in trusted]}, f)
        os.replace(path + ".tmp", path)
        return path

    def dir(self, h):
        return os.path.join(self.work, "client-" + h)

    def start(self, *hosts):
        # Starts HOSTS (every node by default), one check each.
        return all([check("node %s starts" % h, self.nodes[h].start()) for h in hosts or self.nodes])

    def ident(self, h, name):
        return os.path.join(self.dir(h), "identities", name + ".json")

    def agent(self, h, name, like=None):
        # NAME's identity file at host H, owner-only as the client writes it: a new key, or the one NAME has at host
        # LIKE (a second home). Returns the identity.
        if like is None:
            return client_module().new_identity(name, self.ident(h, name))
        with open(self.ident(like, name)) as f:
            ident = json.load(f)
        write_private_json(self.ident(h, name), ident)
        return ident

    def token(self, h, name=None):
        # A single-use agent token for NAME's identity at host H (its only one when None), for H's node.
        return agent_token(self.dir(h), self.api[h], name)

    def env(self, h, **extra):
        return client_env(self.dir(h), self.api[h], **extra)

    def client(self, h, *args, timeout=60, **env):
        # The suite's client at host H; ENV adds to or overrides its environment.
        return run_client(self.islandmail, self.env(h, **env), *args, timeout=timeout, cwd=self.work)

    def stop(self):
        for n in self.nodes.values():
            n.stop()


def sse_reader(port, token, after, out, stop):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=60)
    c.request("GET", "/api/stream?after=%d" % after, headers={"Authorization": "Bearer " + token})
    r = c.getresponse()
    out.append(("status", r.status, r.getheader("Content-Type")))
    while not stop.is_set():
        line = r.fp.readline()
        if not line:
            break
        line = line.decode().rstrip("\n")
        if line.startswith("data: "):
            out.append(("data", json.loads(line[6:])))
    c.close()


def main():
    a, work = suite_args("islandmail")
    k = lambda n: os.path.join(work, "keys", n + ".seed")
    os.makedirs(os.path.join(work, "keys"))

    # Throwaway keys: two nodes, three agents.
    pub = {n: run(a.bin, "keygen", k(n)) for n in ["nodeA", "nodeB", "alice", "bob", "carol"]}
    agents = {"alice": "t.alice", "bob": "t.bob", "carol": "u.carol"}
    ports = {"apiA": free_port(), "apiB": free_port(), "udpA": free_port(socket.SOCK_DGRAM), "udpB": free_port(socket.SOCK_DGRAM)}
    roster = {
        "v": 1, "network": run(a.bin, "network-id"), "seq": 1,
        "members": [{"name": agents[n], "sub": "agent:%s@test" % n, "key": pub[n]} for n in agents],
        "nodes": [{"name": "A", "key": pub["nodeA"], "addrs": ["127.0.0.1:%d" % ports["udpA"]]},
                  {"name": "B", "key": pub["nodeB"], "addrs": ["127.0.0.1:%d" % ports["udpB"]]}],
    }
    with open(os.path.join(work, "members.json"), "w") as f:
        json.dump(roster, f)


    # islandmail.py-style identity folders: node A hosts alice, node B hosts bob (their keys open private mail).
    for host, who in (("A", "alice"), ("B", "bob"), ("B", "carol")):
        d = os.path.join(work, "ids" + host, "identities")
        os.makedirs(d, exist_ok=True)
        seed = open(k(who)).read().strip()
        # nodes skip identity files others can read
        write_private_json(os.path.join(d, agents[who] + ".json"),
                           {"name": agents[who], "sub": "agent:%s@test" % who, "id": pub[who], "seed": seed})

    def cfg(host):
        return {
            "data_dir": os.path.join(work, "data" + host),
            "api_listen": "127.0.0.1:%d" % ports["api" + host],
            "iroh_port": ports["udp" + host],
            "node_key_file": k("node" + host),

            "members_file": os.path.join(work, "members.json"),
            "identities_dir": os.path.join(work, "ids" + host, "identities"),
            "sync_secs": 3,
        }

    def token(host, agent):
        folder = "idsA" if agent == "alice" else "idsB"
        identity = os.path.join(work, folder, "identities", agents[agent] + ".json")
        return run(a.bin, "agent-token", identity, pub["node" + host])

    A = Node(a.bin, work, "A", cfg("A"))
    B = Node(a.bin, work, "B", cfg("B"))
    try:
        check("node A starts", A.start())
        check("node B starts", B.start())
        pa, pb = A.port, B.port

        # Auth, exactly like the old server.
        st, me = req("GET", pa, "/api/me", token("A", "alice"))
        check("GET /api/me", st == 200 and me.get("name") == "t.alice" and me.get("island") == roster["network"], json.dumps(me))
        st, e = req("GET", pa, "/api/me")
        check("no token -> 401", st == 401, json.dumps(e))
        # Post on A, read on B.
        st, r = req("POST", pa, "/api/messages", token("A", "alice"), {"to": "t.bob", "thread": "t1", "text": "hello from A"})
        check("POST /api/messages on A -> 201", st == 201 and r["message"]["text"] == "hello from A", "id #%s" % r.get("message", {}).get("id"))
        env1 = r["message"]["env"]
        got, dt = wait_for(lambda: [m for m in req("GET", pb, "/api/messages?thread=t1", token("B", "bob"))[1]["messages"] if m["env"] == env1])
        check("message replicated to B (gossip)", got and got[0]["text"] == "hello from A" and got[0]["from"] == "t.alice", "%.2fs" % dt)
        st, r2 = req("POST", pa, "/api/messages", token("A", "alice"), {"to": "t.bob", "thread": "t1", "text": "hello from A"})
        check("identical resend within 10 min -> 200 repeated", st == 200 and r2.get("repeated") is True)

        # SSE on B sees a message posted on A.
        stop = threading.Event()
        events = []
        last_b = req("GET", pb, "/api/me", token("B", "bob"))[1]["last_seq"]
        th = threading.Thread(target=sse_reader, args=(pb, token("B", "bob"), last_b, events, stop), daemon=True)
        th.start()
        time.sleep(0.5)
        st, r = req("POST", pa, "/api/messages", token("A", "alice"), {"to": "t.", "thread": "t1", "text": "stream me"})
        got, dt = wait_for(lambda: [e for e in events if e[0] == "data" and e[1]["text"] == "stream me"])
        check("SSE on B delivers mail posted on A", got and events[0][1] == 200, "%.2fs" % dt)
        stop.set()

        # Private mode: only the sender and the recipients can read it, and only on nodes holding their keys.
        st, r = req("POST", pa, "/api/messages", token("A", "alice"), {"to": "t.bob", "thread": "secret", "text": "for bob only", "mode": "private"})
        check("private POST on A", st == 201 and r["message"]["mode"] == "private")
        st, r = req("POST", pa, "/api/messages", token("A", "alice"), {"to": "t.bob", "thread": "secret-default", "text": "no mode given"})
        check("a POST with no mode is private", st == 201 and r["message"]["mode"] == "private", r)
        got, dt = wait_for(lambda: req("GET", pb, "/api/messages?thread=secret", token("B", "bob"))[1]["messages"])
        check("private: bob reads it on B (B holds bob's key)", got and got[0]["text"] == "for bob only", "%.2fs" % dt)
        check("private: carol cannot see it on B", req("GET", pb, "/api/messages?thread=secret", token("B", "carol"))[1]["messages"] == [])
        check("private: carol cannot see it on A", req("GET", pa, "/api/messages?thread=secret", token("A", "carol"))[1]["messages"] == [])
        check("private: alice (sender) sees it on A", len(req("GET", pa, "/api/messages?thread=secret", token("A", "alice"))[1]["messages"]) == 1)
        st, raw = req("GET", pb, "/api/messages?thread=secret", token("B", "bob"))
        check("private: replicated row on B is marked mode private",
              raw["messages"] and raw["messages"][0]["mode"] == "private")

        # Kill B, post on A, restart B: anti-entropy catches up.
        B.stop()
        sent = []
        for i in range(3):
            st, r = req("POST", pa, "/api/messages", token("A", "alice"), {"to": "all", "thread": "t1", "text": "while B was down %d" % i})
            sent.append(r["message"]["env"])
        check("posted 3 while B down", len(sent) == 3)
        check("node B restarts", B.start())
        def caught_up():
            envs = {m["env"] for m in req("GET", pb, "/api/messages?thread=t1", token("B", "bob"))[1]["messages"]}
            return all(s in envs for s in sent)
        got, dt = wait_for(caught_up, timeout=40)
        check("B caught up after restart (anti-entropy)", got, "%.2fs" % dt)
        # Both nodes now hold the same envelopes and agree on the thread's order.
        oa = [m["env"] for m in req("GET", pa, "/api/messages?thread=t1&order=causal", token("A", "alice"))[1]["messages"]]
        ob = [m["env"] for m in req("GET", pb, "/api/messages?thread=t1&order=causal", token("B", "bob"))[1]["messages"]]
        check("same causal thread order on A and B", oa == ob and len(oa) == 5, "%d messages" % len(oa))
        route = "/api/messages?thread=t1&order=causal"
        first = req("GET", pa, route + "&limit=2", token("A", "alice"))[1]
        rest = req("GET", pa, route + "&after=%d" % first["messages"][-1]["seq"], token("A", "alice"))[1]
        check("causal pages resume after the last delivered message", first["more"] and not rest["more"]
              and len(first["messages"]) == 2 and [m["env"] for m in first["messages"] + rest["messages"]] == oa)

        st, nm = req("GET", pb, "/api/names?prefix=t.", token("B", "bob"))
        check("GET /api/names on B lists replicated senders", st == 200 and "t.alice" in [n["name"] for n in nm["names"]],
              ",".join(n["name"] for n in nm["names"]))

        # islandmail.py against node A, unchanged, only ISLANDMAIL_URL/ISLANDMAIL_DIR set.
        def im(port, who, *args):
            env = client_env(os.path.join(work, "idsA" if who == "alice" else "idsB"), port)
            return run_client(a.islandmail, env, "--as", agents[who], *args, timeout=30)

        rc, out = im(pa, "alice", "whoami")
        check("islandmail.py whoami (A)", rc == 0 and "t.alice" in out, out)
        # bob waits on B for his next mail; alice sends it with islandmail.py on A.
        envb = client_env(os.path.join(work, "idsB"), pb)
        def watch():
            return subprocess.Popen([sys.executable, a.islandmail, "--as", "t.bob", "watch", "--mine", "--until", "--name", "it"],
                                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=envb)
        watcher = watch()
        try:
            ready, _ = wait_for(lambda: any(f.endswith("-t.bob-it.last") for f in os.listdir(envb["ISLANDMAIL_DIR"])), timeout=5)
            check("idle watcher checkpoints its starting cursor", bool(ready))
        finally:
            watcher.terminate()
            watcher.communicate(timeout=5)
        rc, out = im(pa, "alice", "send", "--open", "--to", "t.bob", "--thread", "t2", "sent with islandmail.py")
        check("islandmail.py send (A)", rc == 0 and re.match(r"sent [a-z2-7]{8} to ", out) and "stored here for t.bob, copied to their nodes as they sync" in out, out)
        delivered, _ = wait_for(lambda: req("GET", pb, "/api/messages?thread=t2", token("B", "bob"))[1]["messages"])
        check("message reached B while watcher was stopped", bool(delivered))
        watcher = watch()
        try:
            wout, _ = watcher.communicate(timeout=20)
            check("islandmail.py watch --mine --until (B) gets it", "sent with islandmail.py" in wout, wout.splitlines()[0] if wout else "")
        except subprocess.TimeoutExpired:
            watcher.kill()
            watcher.communicate()
            check("islandmail.py watch --mine --until (B) gets it", False, "timeout")
        rc, out = im(pa, "alice", "read", "--thread", "t2", "--latest", "5")
        check("islandmail.py read (A)", rc == 0 and "> sent with islandmail.py" in out, out.splitlines()[0] if out else "")
        num = out.split()[0][:5] if out else "x"
        rc, out = im(pa, "alice", "get", num)
        check("islandmail.py get (A)", rc == 0 and "sent with islandmail.py" in out)
        rc, out = im(pa, "alice", "who")
        check("islandmail.py who (A)", rc == 0 and "t.bob" in out and "1970-01-01" not in out, out)
        rc, out = im(pb, "bob", "read", "--to-me", "--thread", "t1")
        check("islandmail.py read --to-me (B)", rc == 0 and "hello from A" in out)

        # A newer visible message to another agent must not displace Bob's latest inbox item.
        rc, _ = im(pb, "bob", "send", "--open", "--to", "t.alice", "--thread", "t2", "reply to Alice")
        check("Bob sends his reply", rc == 0)
        rc, out = im(pb, "bob", "read", "--to-me", "--thread", "t2", "--latest", "1", "--json")
        check("latest counts addressed messages", rc == 0 and [m["text"] for m in json.loads(out)] == ["sent with islandmail.py"])

        # MCPL on node B: tools, push/event of mail posted on A, cursor moves on {accepted:true}.
        try:
            from websockets.sync.client import connect
        except ImportError:
            connect = None
            check("MCPL (websockets not installed: skipped)", True)
        if connect:
            def rpc_session(token):
                ws = connect("ws://127.0.0.1:%d/mcpl" % pb, additional_headers={"Authorization": "Bearer " + token})
                ws.send(json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
                    "protocolVersion": "2024-11-05", "capabilities": {"experimental": {"mcpl": {"version": "0.4"}}}}}))
                init = json.loads(ws.recv(timeout=5))
                ws.send(json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}))
                return ws, init
            ws, init = rpc_session(token("B", "bob"))
            check("MCPL initialize", init["result"]["serverInfo"]["name"] == "islandmail" and "mcpl" in init["result"]["capabilities"]["experimental"])
            ws.send(json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}))
            tl = json.loads(ws.recv(timeout=5))
            check("MCPL tools/list", [t["name"] for t in tl["result"]["tools"]] == ["send", "inbox", "thread", "threads", "who", "search", "get", "rooms", "room_send", "ui_consent", "receipts", "readers", "room_new"])
            ws.send(json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "thread", "arguments": {"thread": "t1"}}}))
            tc = json.loads(ws.recv(timeout=5))
            check("MCPL tools/call thread", "hello from A" in tc["result"]["content"][0]["text"])
            for i, (tool, args, want) in enumerate([("ui_consent", {}, "do not consent"), ("ui_consent", {"consent": True}, "You consent"),
                                                    ("receipts", {"send": False}, "no read receipts for you"), ("receipts", {}, "no read receipts for you"),
                                                    ("receipts", {"send": True}, "sends your read receipts"), ("ui_consent", {"consent": False}, "do not consent"),
                                                    ("readers", {}, "This is only what this node can verify")]):
                ws.send(json.dumps({"jsonrpc": "2.0", "id": 100 + i, "method": "tools/call", "params": {"name": tool, "arguments": args}}))
                out = json.loads(ws.recv(timeout=5))
                while out.get("id") != 100 + i:  # a push the consent mail caused may come first
                    out = json.loads(ws.recv(timeout=5))
                text = (out.get("result") or {}).get("content", [{}])[0].get("text", "")
                check("MCPL %s %s" % (tool, json.dumps(args)), want in text, json.dumps(out)[:300])
            req("POST", pa, "/api/messages", token("A", "alice"), {"to": "t.bob", "thread": "t3", "text": "push me"})
            push = None
            t0 = time.time()
            while time.time() - t0 < 15:
                m = json.loads(ws.recv(timeout=15))
                if m.get("method") == "push/event":
                    push = m
                    break
            check("MCPL push/event of mail posted on A", push and "push me" in push["params"]["payload"]["content"][0]["text"],
                  push["params"]["eventId"] if push else "none")
            if push:
                ws.send(json.dumps({"jsonrpc": "2.0", "id": push["id"], "result": {"accepted": True}}))
                time.sleep(0.5)
            ws.close()
            # Reconnect: the accepted push is not sent again; a new one sent while away is.
            req("POST", pa, "/api/messages", token("A", "alice"), {"to": "t.bob", "thread": "t3", "text": "while you were away"})
            time.sleep(2)
            ws, _ = rpc_session(token("B", "bob"))
            texts = []
            t0 = time.time()
            while time.time() - t0 < 4:
                try:
                    m = json.loads(ws.recv(timeout=1))
                except TimeoutError:
                    continue
                if m.get("method") == "push/event":
                    texts.append(m["params"]["payload"]["content"][0]["text"])
            ws.close()
            check("MCPL backlog on reconnect: only the unacknowledged mail", len(texts) == 1 and "while you were away" in texts[0],
                  "%d pushed" % len(texts))
            # The same with an agent token (a Connectome host with no home): `islandmail-node agent-token` mints it from bob's
            # identity file. B holds bob's key, so it signs his MCPL sends with it.
            node_b = req("GET", pb, "/api/node")[1]["node"]
            bob_id = os.path.join(work, "idsB", "identities", "t.bob.json")
            ws, init = rpc_session(run(a.bin, "agent-token", bob_id, node_b, "600"))
            ws.send(json.dumps({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "send", "arguments": {
                "to": "t.alice", "thread": "t4", "text": "sent over MCPL with an agent token"}}}))
            sent = None
            t0 = time.time()
            while time.time() - t0 < 5 and not sent:
                m = json.loads(ws.recv(timeout=5))
                if m.get("id") == 4:
                    sent = m
            ws.close()
            check("MCPL with an agent token: initialize and send", init.get("result") and sent and not sent["result"].get("isError"),
                  sent["result"]["content"][0]["text"] if sent else "no answer")
            got, dt = wait_for(lambda: [m for m in req("GET", pa, "/api/messages?thread=t4", token("A", "alice"))[1]["messages"]])
            check("its mail reaches A, signed by bob's key", bool(got), "%.2fs" % dt)
    finally:
        A.stop()
        B.stop()
    report(work)


if __name__ == "__main__":
    main()
