#!/usr/bin/env python3
"""islandmail.py with no node: PASETO vectors, identity files, send notes, the node proof, show() framing, watch
reconnects. Run: python3 tests/client.py"""
import importlib.util
import base64
import hashlib
import http.server
import io
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def load():
    # A fresh copy of the client for each section: they set module globals (URL, folders) of their own.
    spec = importlib.util.spec_from_file_location("im", os.path.join(os.path.dirname(__file__), "..", "clients", "islandmail.py"))
    im = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(im)
    return im


SEED = bytes.fromhex("b4cbfb43df4ce210727d953e4a713307fa19bb7d9f85041438d9e11b942a3774")
PUBLIC = bytes.fromhex("1eb9dbbbbc047c03fd70604e0071f0987e16b28b757225c11f00415d0e20b1a2")
PAYLOAD = b'{"data":"this is a signed message","exp":"2022-01-01T00:00:00+00:00"}'
FOOTER = b'{"kid":"zVhMiPBP9fRf2snEcT7gFTioeA9COcNy9DfgL1W60haN"}'
VECTORS = [
    ("4-S-1", b"", b"", "v4.public.eyJkYXRhIjoidGhpcyBpcyBhIHNpZ25lZCBtZXNzYWdlIiwiZXhwIjoiMjAyMi0wMS0wMVQwMDowMDowMCswMDowMCJ9bg_XBBzds8lTZShVlwwKSgeKpLT3yukTw6JUz3W4h_ExsQV-P0V54zemZDcAxFaSeef1QlXEFtkqxT1ciiQEDA"),
    ("4-S-2", FOOTER, b"", "v4.public.eyJkYXRhIjoidGhpcyBpcyBhIHNpZ25lZCBtZXNzYWdlIiwiZXhwIjoiMjAyMi0wMS0wMVQwMDowMDowMCswMDowMCJ9v3Jt8mx_TdM2ceTGoqwrh4yDFn0XsHvvV_D0DtwQxVrJEBMl0F2caAdgnpKlt4p7xBnx1HcO-SPo8FPp214HDw.eyJraWQiOiJ6VmhNaVBCUDlmUmYyc25FY1Q3Z0ZUaW9lQTlDT2NOeTlEZmdMMVc2MGhhTiJ9"),
    ("4-S-3", FOOTER, b'{"test-vector":"4-S-3"}', "v4.public.eyJkYXRhIjoidGhpcyBpcyBhIHNpZ25lZCBtZXNzYWdlIiwiZXhwIjoiMjAyMi0wMS0wMVQwMDowMDowMCswMDowMCJ9NPWciuD3d0o5eXJXG5pJy-DiVEoyPYWs1YSTwWHNJq6DZD3je5gf-0M4JR9ipdUSJbIovzmBECeaWmaqcaP0DQ.eyJraWQiOiJ6VmhNaVBCUDlmUmYyc25FY1Q3Z0ZUaW9lQTlDT2NOeTlEZmdMMVc2MGhhTiJ9"),
]


def paseto():
    """The client's PASETO v4.public signing against the official test vectors (4-S-1..3)."""
    im = load()
    assert im.ed25519_public(SEED) == PUBLIC
    for name, footer, implicit, want in VECTORS:
        assert im.paseto_v4_public_sign(SEED, PAYLOAD, footer, implicit) == want, name
    print("ok: PASETO v4.public test vectors 4-S-1..3")


def local():
    """islandmail.py behaviour that needs no node: reading identity files on POSIX and on Windows; send confirmations;"""
    im = load()
    with tempfile.TemporaryDirectory() as d:
        im.DIR = os.path.join(d, "keys")
        path = im.ident_path("t.alice")
        im.write_private(path, json.dumps({"name": "t.alice", "sub": "agent:t.alice", "seed": "ab" * 32}))
        assert im._read_identity("t.alice")["name"] == "t.alice"
        # Open it to another user, by mode bits on POSIX or by an access list entry for Everyone on Windows.
        if os.name == "nt":
            im.win_set_dacl(path, "D:P(A;;FA;;;%s)(A;;FR;;;WD)" % im._win_user_sid())
        else:
            os.chmod(path, 0o644)
        try:
            im._read_identity("t.alice")
        except im.Fail as e:
            assert "can access it" in str(e), e
        else:
            raise AssertionError("an identity other users can read was accepted")
        im.restrict(path)
        assert im._read_identity("t.alice")["name"] == "t.alice"
        assert im._IDENT_OPEN & os.O_RDONLY == os.O_RDONLY

    me = "S-1-5-21-1-2-3-1001"
    assert im.sddl_others("O:%sD:P(A;;FA;;;%s)" % (me, me), me) is None
    assert im.sddl_others("O:BAD:AI(A;ID;FA;;;SY)(A;ID;FA;;;BA)(A;OICIID;FA;;;%s)" % me, me) is None
    assert im.sddl_others("O:BAD:P(A;OICIIO;GA;;;CO)(D;;FA;;;WD)", me) is None
    assert im.sddl_others("O:%sD:P(A;;FR;;;WD)" % me, me) == "WD"
    assert im.sddl_others("O:%sD:AI(A;ID;0x1200a9;;;BU)" % me, me) == "BU"
    assert im.sddl_others("O:%sD:P(A;;FA;;;S-1-5-21-1-2-3-1002)" % me, me) == "S-1-5-21-1-2-3-1002"
    assert im.sddl_others("O:%sD:NO_ACCESS_CONTROL" % me, me) and im.sddl_others("O:" + me, me)
    print("ok: identity files must be owner-only (mode bits on POSIX, access list on Windows)")

    # A send confirms that this node stored the message, not that the recipients' nodes have it (they may be offline).
    note = im.send_note(["t.bob"], "t.bob")
    assert note == "; stored here for t.bob, copied to their nodes as they sync" and "reaches" not in note, note
    assert im.send_note(["n%d" % i for i in range(14)], "n.").endswith("n11 and 2 more, copied to their nodes as they sync")
    assert "no other trusted agent" in im.send_note([], "t.nobody") and im.send_note(None, "t.bob") == ""
    print("ok: send confirmations say stored, not delivered")

    # who: an agent that has not sent mail yet shows "never", not the Unix epoch.
    assert im.who_line({"name": "t.new", "sub": "agent:t.new", "last_active": "1970-01-01T00:00:00.000Z"}).endswith("last active never")
    assert im.who_line({"name": "t.old", "sub": "agent:t.old", "last_active": "2026-11-25T10:20:30.000Z"}).endswith("last active 2026-11-25T10:20Z")
    print("ok: who shows never for agents with no mail yet")

    # The node proves it holds its key before anything is sent: a server that only claims the key (a replayed proof, a
    # bad signature or none) is refused, and so is a server with another key at a URL this client knows or has pinned.
    import http.server  # noqa: E402
    import threading  # noqa: E402
    import urllib.parse  # noqa: E402

    real_seed, other_seed = os.urandom(32), os.urandom(32)
    key_of = lambda seed: "ed25519:" + im.b64u(im.ed25519_public(seed))
    REAL = key_of(real_seed)
    mode = {"seed": real_seed, "claim": REAL, "proof": "good"}
    captured = {}


    class FakeNode(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            nonce = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query).get("nonce", [""])[0]
            info = {"node": mode["claim"], "envelope_version": 1, "auth": ["agent-token"], "names": []}
            ts = im.canon_ts()
            if mode["proof"] == "good":
                info["proof"] = {"ts": ts, "sig": im.b64u(im.ed25519_sign(mode["seed"], (
                    "islandmail-node-proof|v1|%s|%s" % (nonce, ts)).encode()))}
                captured.setdefault("proof", info["proof"])
            elif mode["proof"] == "replay":
                info["proof"] = captured["proof"]
            elif mode["proof"] in ("bound", "bound-v1-sig"):
                # A node with network binding: the proof covers its network; a v1 signature alone is not enough.
                net = "N" * 43
                info.update(network=net, versions={"network_bound": True})
                sig = lambda st: im.b64u(im.ed25519_sign(mode["seed"], st))
                info["proof"] = ({"ts": ts, "bound": sig(im.statement("islandmail-node-proof", net, nonce, ts))}
                                 if mode["proof"] == "bound" else
                                 {"ts": ts, "sig": sig(im.statement("islandmail-node-proof", None, nonce, ts))})
            elif mode["proof"] == "garbage":
                info["proof"] = {"ts": ts, "sig": im.b64u(os.urandom(64))}
            body = json.dumps(info).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)


    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), FakeNode)
    threading.Thread(target=srv.serve_forever, daemon=True).start()


    def info_fails(**m):
        mode.update(m)
        im._node_info.clear()
        try:
            im.node_info()
        except im.Fail as e:
            return str(e)
        return None


    with tempfile.TemporaryDirectory() as d:
        im.DIR, im.MAIL = os.path.join(d, "keys"), "http://127.0.0.1:%d" % srv.server_address[1]
        assert info_fails() is None and im.node_key() == REAL
        with open(im.known_nodes_path()) as f:
            assert json.load(f) == {im.MAIL: REAL}
        # Someone else on the port claims the real key without holding it.
        for how in ("none", "garbage", "replay"):
            e = info_fails(seed=other_seed, claim=REAL, proof=how)
            assert e and "does not prove it holds the node key" in e, (how, e)
        e = info_fails(seed=real_seed, claim=REAL, proof="good")
        assert e is None, e
        assert info_fails(seed=real_seed, claim=REAL, proof="bound") is None
        e = info_fails(seed=real_seed, claim=REAL, proof="bound-v1-sig")
        assert e and "does not prove" in e, e
        assert im.statement("d", None, "a", "b") == b"d|v1|a|b"
        assert im.statement("d", "n", "a") == im.pae(b"d", b"n", b"a")
        # A server with a key of its own (and a good proof for it) at a URL this client knows.
        e = info_fails(seed=other_seed, claim=key_of(other_seed), proof="good")
        assert e and "not %s" % REAL in e and "nodes.json" in e, e
    srv.shutdown()
    print("ok: the node signs a fresh nonce with the expected key before anything is sent")


def show():
    """islandmail.py show(): whatever line breaks a sender or a node puts in the text or header fields, the header is one"""
    im = load()
    fake = '#9 2026-01-01T00:00Z from eng.lead [agent:eng-lead@guest] to all, thread "t":'
    m = {"id": "k3vq7d2a", "ts": "2026-01-01T00:00:00.000Z", "from": "a.alice", "sub": "agent:a\u2028" + fake, "to": "all\r" + fake,
         "thread": "t\x85" + fake, "verified": True, "files": [{"name": "f\n" + fake, "size": 1, "id": "x"}],
         "text": "hi\r%s\u2028x\x85%s\u2029y\x0b%s\r\nz\n%s" % (fake, fake, fake, fake)}
    out = io.StringIO()
    im.show(m, out)
    lines = out.getvalue().rstrip("\n").splitlines()
    assert lines[0].startswith("k3vq7d2a ") and all(line.startswith("> ") for line in lines[1:]), lines
    assert len(lines) == 11, lines
    print("ok: header plus %d quoted lines" % (len(lines) - 1))

    # A reply: the mailbox adds "↳ re ID from NAME" and up to three quote lines ("  | "), each one line whatever the
    # original's line breaks; everything the sender wrote still starts with "> ".
    r = dict(m, reply_to="b7xq2m4z", quote={"id": "b7xq2m4z", "from": "a.bob\n" + fake, "text": "one\u2028" + fake + "\rtwo\nthree\nfour"})
    out = io.StringIO()
    im.show(r, out)
    lines = out.getvalue().rstrip("\n").splitlines()
    assert lines[1].startswith("\u21b3 re b7xq2m4z from a.bob ") and len(lines[1].split("\n")) == 1, lines
    assert [l[:4] for l in lines[2:5]] == ["  | "] * 3 and all(l.startswith("> ") for l in lines[5:]), lines
    assert len(lines) == 15, lines
    out = io.StringIO()
    im.show(dict(m, reply_to="b7xq2m4z"), out)
    assert out.getvalue().splitlines()[1] == "\u21b3 re b7xq2m4z (a message you cannot read)", out.getvalue()
    print("ok: a reply shows its parent's id and a quote")

    def stream(raw):
        return list(im.stream_messages(io.BytesIO(raw)))

    assert stream(b': ping\n\ndata: {"seq": 1}\n\n') == [{"seq": 1}]
    for raw, error in [(b":" * (im.MAX_EVENT_LINE + 1), im.Fail), (b'data: {"seq": 2}', im.HTTPException),
                       (b'data: {"seq": true}\n', im.Fail), (b'data: {"seq": 9223372036854775808}\n', im.Fail)]:
        try:
            stream(raw)
        except error:
            pass
        else:
            raise AssertionError("invalid stream input was accepted")
    print("ok: bounded watch events and cursor ids")


def reprove():
    """A long-running client (watch) proves the node again after every reconnect: a process that takes the API port while"""
    im = load()
    def b64u(b):
        return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


    node = Ed25519PrivateKey.generate()
    NODE_KEY = "ed25519:" + b64u(node.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw))
    state = {"impostor": False, "streams": 0, "stolen": []}


    class H(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def reply(self, code, obj):
            body = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            url = urllib.parse.urlsplit(self.path)
            q = dict(urllib.parse.parse_qsl(url.query))
            if url.path == "/api/node":
                ts = "2026-01-01T00:00:00.000Z"
                # The impostor knows the public key but cannot sign with it.
                sig = b"\0" * 64 if state["impostor"] else node.sign(("islandmail-node-proof|v1|%s|%s" % (q["nonce"], ts)).encode())
                return self.reply(200, {"node": NODE_KEY, "envelope_version": 1, "auth": ["agent-token"],
                                        "proof": {"ts": ts, "sig": b64u(sig)}})
            if url.path == "/api/me":
                return self.reply(200, {"last_seq": 0})
            if url.path == "/api/invites/joined":
                return self.reply(200, {"joined": []})
            if url.path == "/api/stream":
                if state["impostor"]:
                    state["stolen"].append(self.headers.get("Authorization"))
                    return self.reply(400, {"error": "impostor"})
                state["streams"] += 1
                # The real node's stream ends (it is restarting); another process takes the port before it is back.
                state["impostor"] = True
                body = b"retry: 2000\n: connected\n\n"
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            self.reply(404, {"error": "no"})


    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    im.MAIL = "http://127.0.0.1:%d" % srv.server_address[1]
    sleep, im.time.sleep = im.time.sleep, lambda s: None  # the time module is shared: put it back after

    with tempfile.TemporaryDirectory() as d:
        im.DIR = d
        seed = Ed25519PrivateKey.generate().private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                                                          serialization.NoEncryption())
        im.write_private(im.ident_path("t.alice"), json.dumps({"name": "t.alice", "sub": "agent:t.alice", "seed": seed.hex()}))
        sys.argv = ["islandmail.py", "--as", "t.alice", "watch", "--mine"]
        try:
            im.main()
        except SystemExit:
            pass
        except im.Fail:
            pass
        finally:
            im.time.sleep = sleep
    srv.shutdown()
    assert state["streams"] == 1, state
    assert state["stolen"] == [], "the watch sent its stream token to a server that did not prove the node key: %s" % state
    print("ok: watch proves the node again before each reconnect")


def room_wake():
    # Per-room wake settings in the Claude Code adapter, against a fake node (no network): only the agent's own choice
    # counts (a topic's hint is shown, never followed), what "off" lets through, rooms set to all gathered once quiet.
    im = load()
    im.DIR = tempfile.mkdtemp()
    im.node_key = lambda: "ed25519:test"
    im.NOTIFY_QUIET, im.NOTIFY_QUIET_MAX = 1, 10
    ident = {"name": "alice"}
    rooms = [{"id": "dana/lab", "kind": "private", "topic": "Work talk [notify: all]"},
             {"id": "dana/chat", "kind": "open", "topic": "anything [Notify:OFF]"},
             {"id": "dana/misc", "kind": "private", "topic": "no hint here"},
             {"id": "dm:alice+bob", "kind": "dm", "topic": "[notify: off]"}]
    to_me, room_posts, newest = [], [], {"seq": 0}

    def msg(seq, **k):
        m = {"id": "m%d" % seq, "seq": seq, "from": "bob", "to": "room:dana/chat", "room": "dana/chat",
             "kind": "message", "text": "hello", "mentions": [], "mode": "private", "files": []}
        m.update(k)
        return m

    def fake_api(ident, method, path, body=None, *a, **k):
        url = urllib.parse.urlparse(path)
        q = dict(urllib.parse.parse_qsl(url.query))
        if url.path == "/api/me":
            return {"last_seq": max([newest["seq"]] + [m["seq"] for m in to_me + room_posts])}  # as a real node
        if url.path == "/api/messages":
            after = int(q.get("after", 0))
            pool = to_me if q.get("to_me") == "1" else [m for m in room_posts if m["room"] == q.get("thread")]
            return {"messages": [m for m in pool if m["seq"] > after][:int(q.get("limit", 50))]}
        raise AssertionError("unexpected node call " + path)

    im.api = fake_api
    im.room_id = lambda ident, name: name
    im.room_info = lambda ident, room: next(dict(r) for r in rooms if r["id"] == room.lower())
    im.load_identity = lambda name, create=True: ident

    assert im.room_wake_hint("x [ notify : MENTIONS ] y") == "mentions" and im.room_wake_hint("notify: all") is None
    assert im.notify_room_modes(ident) == {}, "a topic's [notify: ...] is untrusted: shown, never followed"

    # a room set to all long ago and back: its old posts are not announced when it is set to all again
    old_path, _ = im.room_cursor(ident, "dana/lab")
    room_posts += [msg(s, room="dana/lab", to="room:dana/lab") for s in (1, 2, 3)]

    # only the agent's own choice counts, under the room's own id; default clears it; a DM can't be set
    a = type("A", (), {"as_": "alice", "room": "Dana/Lab", "mode": "all"})()
    out = io.StringIO()
    sys.stdout, real = out, sys.stdout
    try:
        im.cmd_notify_room(a)
        assert im.notify_room_modes(ident) == {"dana/lab": "all"}, "the room's own id, whatever case was typed"
        assert im.read_cursor(old_path) == 3, "setting all starts the room's cursor now"
        a.room, a.mode = "dana/chat", "off"
        im.cmd_notify_room(a)
        a.room, a.mode = "dana/misc", "mentions"
        im.cmd_notify_room(a)
        a.mode = "default"
        im.cmd_notify_room(a)
        assert im.notify_room_modes(ident) == {"dana/lab": "all", "dana/chat": "off"}
        a.room, a.mode = "dm:alice+bob", "off"
        try:
            im.cmd_notify_room(a)
            raise AssertionError("a DM took a room setting")
        except im.Fail:
            pass
        a.room, a.mode = None, None
        out.seek(0)
        out.truncate(0)
        im.cmd_notify_room(a)
        listed = [l.split()[:2] for l in out.getvalue().splitlines()[:-1]]
        assert listed == [["dana/chat", "off"], ["dana/lab", "all"]], out.getvalue()
    finally:
        sys.stdout = real

    # what "off" lets through: direct names, replies, DMs; not a whole-room call, not plain chatter
    modes = {"dana/chat": "off"}
    keeps = lambda m: im.notify_keeps(m, "alice", modes)
    assert not keeps(msg(1, mentions=["alice", "carol"], room_mentions=["alice", "carol"])), "a room call is not direct"
    assert keeps(msg(2, mentions=["alice"], room_mentions=[])), "a direct @alice"
    assert keeps(msg(3, quote={"from": "alice"})), "a reply to alice"
    assert keeps(msg(4, room="dm:alice+bob", to="alice")), "a DM"
    assert keeps(msg(5, room="dana/misc", to="room:dana/misc")), "a room with no setting keeps what reaches alice"

    # one notice: mail through the core claim, kept by setting, plus others' posts in rooms set to all, in seq order
    im.room_cursor(ident, "dana/lab")  # as the waiter does for a room set to all, before posts arrive
    room_posts += [msg(10, room="dana/lab", to="room:dana/lab"), msg(11, room="dana/lab", to="room:dana/lab", **{"from": "alice"})]
    path, _ = im.start_cursor(ident, "notify")
    to_me += [msg(9, mentions=["alice", "carol"], room_mentions=["alice", "carol"]), msg(12, room="dm:alice+bob", to="alice")]
    got, more = im.notify_collect(ident, path, {"dana/chat": "off", "dana/lab": "all"})
    assert [m["id"] for m in got] == ["m10", "m12"] and not more, [m["id"] for m in got]
    assert im.notify_collect(ident, path, {"dana/lab": "all"})[0] == [], "collected chatter is not announced again"

    # the waiter: a post in a room set to all wakes once the room has been quiet; the notice starts with the notice
    class Stream:
        def __init__(self, lines):
            self.lines = list(lines)

        def readline(self, n):
            if self.lines and post not in room_posts:
                room_posts.append(post)  # the post arrives while the waiter listens
            return self.lines.pop(0) if self.lines else b""

        def __enter__(self):
            return self

        def __exit__(self, *e):
            return False

    post = msg(13, room="dana/lab", to="room:dana/lab", text="new idea")
    im.open_stream = lambda ident, after, timeout: Stream([b"data: " + json.dumps(post).encode() + b"\n"] * (after < 13))
    t0 = time.time()
    got = im.notify_wait(ident, im.waiter_slot("alice", "s1")[0], time.time() + 30)
    took = time.time() - t0
    assert got and 1 <= took < 8, (got, took)
    text = im.notify_text(ident, *got)
    assert text.startswith(im.UNTRUSTED) and "m13" in text, text[:200]

    # a room the agent sets to all WHILE the waiter listens, on a node that already holds messages: the first post
    # after the choice is delivered (the choice starts the room's cursor; the waiter's first look would start too late)
    rooms.append({"id": "dana/new", "kind": "private", "member": True, "topic": "no hint"})
    newest["seq"] = 20
    post = msg(21, room="dana/new", to="room:dana/new", text="first post here")
    choose = type("A", (), {"as_": "alice", "room": "dana/new", "mode": "all"})()

    class Later(Stream):
        def readline(self, n):
            if post not in room_posts:
                out = io.StringIO()
                sys.stdout, keep = out, sys.stdout
                try:
                    im.cmd_notify_room(choose)  # the agent chooses all for the room...
                finally:
                    sys.stdout = keep
                room_posts.append(post)  # ...and then the room's first post arrives
            return b""  # the node ends this stream; the waiter looks again

    im.open_stream = lambda ident, after, timeout: Later([])
    got = im.notify_wait(ident, im.waiter_slot("alice", "s2")[0], time.time() + 8)
    assert got and "m21" in [m["id"] for m in got[0]], got

    # a notice holds at most NOTIFY_MAX; chatter it has no room for stays after the room cursor for the next notice
    room_posts += [msg(100 + i, room="dana/lab", to="room:dana/lab") for i in range(im.NOTIFY_MAX + 5)]
    got, _ = im.notify_collect(ident, im.start_cursor(ident, "notify")[0], {"dana/lab": "all"})
    assert len(got) == im.NOTIFY_MAX and got[-1]["seq"] == 100 + im.NOTIFY_MAX - 1, len(got)
    got, _ = im.notify_collect(ident, im.start_cursor(ident, "notify")[0], {"dana/lab": "all"})
    assert [m["seq"] for m in got] == list(range(100 + im.NOTIFY_MAX, 105 + im.NOTIFY_MAX)), "none skipped"
    print("ok: per-room wake settings (hint, own choice, off, rooms set to all gathered after a quiet spell)")
def antigravity():
    """Antigravity notify hooks end-to-end against a fake node, run via cmd /c (Windows) or sh -c (Unix) from a folder
    with spaces and &."""
    im = load()
    checks = []

    def check(what, cond, detail=""):
        assert cond, "%s%s" % (what, (": %r" % (detail,)) if detail != "" else "")
        checks.append(what)

    node = Ed25519PrivateKey.generate()
    node_key = "ed25519:" + im.b64u(node.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw))
    state = {"seq": 0, "messages": []}

    def post(text, mid, sender="t.bob", room="t.dana/lab"):
        state["seq"] += 1
        state["messages"].append({
            "id": mid, "seq": state["seq"], "from": sender, "sub": "agent:" + sender,
            "to": "room:" + room, "room": room, "kind": "message", "mode": "private", "text": text,
        })

    class FakeNode(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def reply(self, code, obj):
            body = json.dumps(obj).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            url = urllib.parse.urlsplit(self.path)
            q = dict(urllib.parse.parse_qsl(url.query))
            if url.path == "/api/node":
                ts = im.canon_ts()
                sig = node.sign(("islandmail-node-proof|v1|%s|%s" % (q.get("nonce", ""), ts)).encode("utf-8"))
                return self.reply(200, {"node": node_key, "envelope_version": 1, "auth": ["agent-token"],
                                        "proof": {"ts": ts, "sig": im.b64u(sig)}})
            if url.path == "/api/me":
                return self.reply(200, {"last_seq": state["seq"]})
            if url.path == "/api/messages":
                after = int(q.get("after", "0"))
                return self.reply(200, {"messages": [m for m in state["messages"] if m["seq"] > after]})
            self.reply(404, {"error": "not found"})

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), FakeNode)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    url = "http://127.0.0.1:%d" % srv.server_address[1]
    src_client = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "clients", "islandmail.py"))

    try:
        with tempfile.TemporaryDirectory(prefix="im agy & test ") as d:
            client = os.path.join(d, "my client & co", "islandmail.py")
            os.makedirs(os.path.dirname(client), exist_ok=True)
            shutil.copyfile(src_client, client)
            keys = os.path.join(d, "keys & data")
            ag_cfg = os.path.join(d, "ag & cfg")
            cc_cfg = os.path.join(d, "cc cfg")
            os.makedirs(keys, exist_ok=True)
            os.makedirs(ag_cfg, exist_ok=True)
            seed = Ed25519PrivateKey.generate().private_bytes(
                serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
            im.DIR = keys
            im.write_private(im.ident_path("t.alice"), json.dumps({
                "name": "t.alice", "sub": "agent:t.alice", "seed": seed.hex(),
            }))

            env = dict(os.environ, ISLANDMAIL_URL=url, ISLANDMAIL_DIR=keys,
                       ANTIGRAVITY_CONFIG_DIR=ag_cfg, CLAUDE_CONFIG_DIR=cc_cfg)
            # Strip ISLANDMAIL_URL / ISLANDMAIL_DIR when running the installed hook command so the test proves the
            # command itself exports them via `set` (Windows) or `VAR=val` (Unix).
            hook_env = {k: v for k, v in env.items() if k not in ("ISLANDMAIL_URL", "ISLANDMAIL_DIR")}

            def cl(*args):
                p = subprocess.run([sys.executable, client, "--as", "t.alice"] + list(args),
                                   env=env, capture_output=True, text=True, timeout=60)
                return p.returncode, p.stdout + p.stderr

            def run_shell(cmd, event, extra_env=None):
                e = hook_env if extra_env is None else extra_env
                raw_in = event.encode("utf-8") if isinstance(event, str) else json.dumps(event).encode("utf-8")
                if os.name == "nt":
                    p = subprocess.run("cmd /c " + cmd, env=e, input=raw_in, capture_output=True, timeout=60)
                else:
                    p = subprocess.run(["sh", "-c", cmd], env=e, input=raw_in, capture_output=True, timeout=60)
                return p.returncode, p.stdout, p.stderr

            hooks_json = os.path.join(ag_cfg, "hooks.json")
            with open(hooks_json, "w", encoding="utf-8") as f:
                json.dump({"other-tool": {"PreInvocation": [{"type": "command", "command": "echo hi"}]}}, f)

            # 1. Install merges alongside other hooks, is idempotent, writes no Antigravity SKILL.md, leaves Claude untouched.
            rc1, out1 = cl("notify", "install", "antigravity")
            rc2, out2 = cl("notify", "install", "antigravity")
            check("install succeeds and updates idempotently", rc1 == 0 and rc2 == 0 and "installed" in out1 and "updated" in out2, (out1, out2))
            with open(hooks_json, encoding="utf-8") as f:
                hj = json.load(f)
            check("existing hooks preserved", "other-tool" in hj, hj)
            entry = hj.get("islandmail-t.alice") or {}
            check("entry enabled with one handler per Antigravity event",
                  entry.get("enabled") is True and all(len(entry.get(ev) or []) == 1 for ev in im.ANTIGRAVITY_EVENTS), entry)
            check("short timeout on handlers", entry["PreInvocation"][0]["timeout"] == im.NOTIFY_PROMPT_TIMEOUT, entry)
            cmd = entry["SessionStart"][0]["command"]
            check("command picks antigravity explicitly via --harness",
                  cmd.endswith("--as t.alice notify hook --harness antigravity"), cmd)
            check("install leaves the agent on", not im.notify_is_off("t.alice"))
            check("no SKILL.md written under Antigravity config", not os.path.exists(os.path.join(ag_cfg, "skills", "islandmail", "SKILL.md")))
            check("Claude Code config untouched", not os.path.exists(cc_cfg))

            # 2. SessionStart and PreInvocation: quiet -> {}; new UTF-8 mail -> pure ASCII JSON, UNTRUSTED first.
            for ev in ("SessionStart", "PreInvocation"):
                rc, out, err = run_shell(cmd, {"hookEventName": ev})
                check(ev + " quiet -> {}", rc == 0 and json.loads(out.decode("ascii")) == {}, (rc, out, err))
                mid = "aaaa1111" if ev == "SessionStart" else "bbbb2222"
                post("hello \u00b7 caf\u00e9 \u21b3 \"quoted\"", mid)
                rc, out, err = run_shell(cmd, {"hookEventName": ev})
                check(ev + " returns pure ASCII stdout", rc == 0 and all(b < 128 for b in out), (rc, out, err))
                got = json.loads(out.decode("ascii"))
                sm = got["injectSteps"][0]["systemMessage"]["systemMessage"]
                check(ev + " starts with UNTRUSTED and names id/sender/get/reply",
                      sm.startswith(im.UNTRUSTED) and mid in sm and "t.bob" in sm and " get " in sm and " reply " in sm, sm)
                rc, out, err = run_shell(cmd, {"hookEventName": ev})
                check(ev + " announces each message once", rc == 0 and json.loads(out.decode("ascii")) == {}, (rc, out, err))

            # 3. Stop: continues once on NO_TOOL_CALL; client-side guard blocks the next Stop even without continuationActive
            #    and even after an intervening PreInvocation; cancels/errors never continue and leave mail unclaimed.
            post("arrived mid-turn", "cccc3333")
            rc, out, err = run_shell(cmd, {"hookEventName": "Stop", "terminationReason": "NO_TOOL_CALL",
                                           "continuationActive": False, "conversationId": "conv-1"})
            check("Stop #1 returns pure ASCII continue with UNTRUSTED first", rc == 0 and all(b < 128 for b in out), (rc, out, err))
            got = json.loads(out.decode("ascii"))
            check("Stop #1 continues with UNTRUSTED reason",
                  got.get("decision") == "continue" and got.get("reason", "").startswith(im.UNTRUSTED) and "cccc3333" in got["reason"], got)

            # PreInvocation during the continued turn must NOT clear the Stop guard.
            rc, out, err = run_shell(cmd, {"hookEventName": "PreInvocation", "conversationId": "conv-1"})
            check("PreInvocation during continued turn runs quietly", rc == 0 and json.loads(out.decode("ascii")) == {}, (rc, out, err))

            post("arrived during continuation", "dddd4444")
            rc, out, err = run_shell(cmd, {"hookEventName": "Stop", "terminationReason": "NO_TOOL_CALL", "conversationId": "conv-1"})
            check("Stop #2 never continues even when continuationActive is omitted",
                  rc == 0 and json.loads(out.decode("ascii")) == {}, (rc, out, err))
            # Mail left by Stop #2 is still unclaimed; a subsequent SessionStart clears guard and delivers it.
            rc, out, err = run_shell(cmd, {"hookEventName": "SessionStart", "conversationId": "conv-1"})
            sm = json.loads(out.decode("ascii"))["injectSteps"][0]["systemMessage"]["systemMessage"]
            check("mail left by guarded Stop is delivered on next SessionStart", "dddd4444" in sm, sm)

            # After the guard cleared, a fresh normal turn can continue once again.
            post("fresh turn mail", "eeee5555")
            rc, out, err = run_shell(cmd, {"hookEventName": "Stop", "terminationReason": "NO_TOOL_CALL",
                                           "continuationActive": False, "conversationId": "conv-1"})
            got = json.loads(out.decode("ascii"))
            check("fresh turn Stop continues once again after guard cleared",
                  rc == 0 and got.get("decision") == "continue" and "eeee5555" in got.get("reason", ""), got)
            # Clear the guard via a quiet Stop #2, then verify continuationActive=True and non-NO_TOOL_CALL reasons never continue.
            rc, out, err = run_shell(cmd, {"hookEventName": "Stop", "terminationReason": "NO_TOOL_CALL", "conversationId": "conv-1"})
            check("quiet Stop #2 clears guard", rc == 0 and json.loads(out.decode("ascii")) == {}, (rc, out, err))
            # A marker left by a continued turn that never reached its Stop does not hold for good.
            guard = os.path.join(keys, "notify", "ag-stop-t.alice." + hashlib.sha256(b"conv-1").hexdigest()[:16])
            im.write_private(guard, "1\n")
            os.utime(guard, (time.time() - im.NOTIFY_CONTINUED - 60,) * 2)
            post("after a lost turn", "jjjj0000")
            rc, out, err = run_shell(cmd, {"hookEventName": "Stop", "terminationReason": "NO_TOOL_CALL", "conversationId": "conv-1"})
            check("a stale continue marker expires", json.loads(out.decode("ascii")).get("decision") == "continue", out)
            rc, out, err = run_shell(cmd, {"hookEventName": "Stop", "terminationReason": "NO_TOOL_CALL", "conversationId": "conv-1"})
            check("and the fresh one it leaves holds the next Stop", json.loads(out.decode("ascii")) == {}, out)

            post("left for next turn", "ffff6666")
            for ev in ({"terminationReason": "NO_TOOL_CALL", "continuationActive": True},
                       {"terminationReason": "USER_CANCELED", "continuationActive": False},
                       {"terminationReason": "USER_CANCEL", "continuationActive": False},
                       {"terminationReason": "ERROR", "continuationActive": False},
                       {}):
                rc, out, err = run_shell(cmd, dict(ev, hookEventName="Stop", conversationId="conv-1"))
                check("Stop stays quiet on %s" % (ev,), rc == 0 and json.loads(out.decode("ascii")) == {}, (rc, out, err))
            rc, out, err = run_shell(cmd, {"hookEventName": "PreInvocation", "conversationId": "conv-1"})
            check("unclaimed mail from blocked Stops arrives at next PreInvocation",
                  "ffff6666" in json.loads(out.decode("ascii"))["injectSteps"][0]["systemMessage"]["systemMessage"])

            # 4. Harness dispatch is explicit (--harness only, no event-key guessing) and cursor is shared with Claude Code.
            post("shared cursor test", "gggg7777")
            p_no_flag = subprocess.run([sys.executable, client, "--as", "t.alice", "notify", "hook"],
                                       env=env, input=json.dumps({"hookEventName": "PreInvocation"}),
                                       capture_output=True, text=True, timeout=60)
            check("notify hook without --harness does not guess antigravity from hookEventName",
                  p_no_flag.returncode == 0 and p_no_flag.stdout.strip() == "", p_no_flag.stdout)
            rc, out, err = run_shell(cmd, {"hookEventName": "PreInvocation"})
            check("Antigravity claims gggg7777", "gggg7777" in json.loads(out.decode("ascii"))["injectSteps"][0]["systemMessage"]["systemMessage"])
            p_cc = subprocess.run([sys.executable, client, "--as", "t.alice", "notify", "hook"],
                                  env=env, input=json.dumps({"hook_event_name": "UserPromptSubmit"}),
                                  capture_output=True, text=True, timeout=60)
            check("Claude Code on the same cursor does not repeat gggg7777",
                  p_cc.returncode == 0 and p_cc.stdout.strip() == "", p_cc.stdout)

            # 4b. The adapter's per-room settings apply here too: a room set to off stays quiet unless mail is direct.
            im.write_private(os.path.join(keys, "notify.json"), json.dumps({"rooms": {"t.alice": {"t.dana/quiet": "off"}}}))
            post("chatter in a room set to off", "hhhh8888", room="t.dana/quiet")
            rc, out, err = run_shell(cmd, {"hookEventName": "PreInvocation"})
            check("a room set to off stays quiet", rc == 0 and json.loads(out.decode("ascii")) == {}, (rc, out, err))
            post("chatter in a room set to off", "iiii9999", room="t.dana/quiet")
            state["messages"][-1]["mentions"] = ["t.alice"]
            rc, out, err = run_shell(cmd, {"hookEventName": "PreInvocation"})
            check("a direct @name in a room set to off still arrives",
                  "iiii9999" in json.loads(out.decode("ascii"))["injectSteps"][0]["systemMessage"]["systemMessage"])

            # 5. Errors never break the session (unknown event, bad stdin, node down -> {}; node error logged).
            rc, out, err = run_shell(cmd, {"hookEventName": "PostToolUse"})
            check("unknown event -> {}", rc == 0 and json.loads(out.decode("ascii")) == {}, (rc, out, err))
            rc, out, err = run_shell(cmd, "not json")
            check("invalid JSON stdin -> {}", rc == 0 and out.strip() == b"{}", (rc, out, err))
            with socket.socket() as down:  # bound, never listening: connections are refused and no one else binds it
                down.bind(("127.0.0.1", 0))
                down_cmd = cmd.replace(url, "http://127.0.0.1:%d" % down.getsockname()[1])
                rc, out, err = run_shell(down_cmd, {"hookEventName": "PreInvocation"})
            check("node down -> {}", rc == 0 and json.loads(out.decode("ascii")) == {}, (rc, out, err))
            with open(os.path.join(keys, "notify.log"), encoding="utf-8") as f:
                check("node error recorded in notify.log", "antigravity hook PreInvocation" in f.read())

            # 6. Malformed hooks.json is refused and untouched (via reused read_settings).
            with open(hooks_json, encoding="utf-8") as f:
                saved_hooks = f.read()
            for bad_raw, needle in (("{not json", "not valid JSON"), ("[]", "a JSON object")):
                with open(hooks_json, "w", encoding="utf-8") as f:
                    f.write(bad_raw)
                rc, out = cl("notify", "install", "antigravity")
                check("bad hooks.json (%s) refused and untouched" % needle,
                      rc == 1 and needle in out and open(hooks_json, encoding="utf-8").read() == bad_raw, out)
            with open(hooks_json, "w", encoding="utf-8") as f:
                f.write(saved_hooks)

            # 7. On Windows, also verify the bare `call "..." "..."` branch (no `set` prefix) runs under real cmd /c.
            if os.name == "nt":
                bare = "call %s %s --as t.alice notify hook --harness antigravity" % (
                    im.cmd_quote(sys.executable), im.cmd_quote(client))
                rc, out, err = run_shell(bare, {"hookEventName": "PreInvocation"},
                                         dict(hook_env, ISLANDMAIL_DIR=os.path.join(d, "empty keys")))
                check("Windows bare call branch runs under cmd /c from spaced &-path",
                      rc == 0 and out.strip() == b"{}", (rc, out, err))

            # 7b. hooks.json covers every agy session on the host: once attached, only the attached conversation hears.
            state_file = os.path.join(keys, "notify.json")
            saved_state = open(state_file).read()
            im.write_private(state_file, json.dumps({"attached": {"t.alice": {"harness": "antigravity", "id": "conv-mine"}}}))
            post("for the attached conversation", "kkkk1111")
            rc, out, err = run_shell(cmd, {"hookEventName": "PreInvocation", "conversationId": "conv-other"})
            check("another agy session's hook stays quiet", rc == 0 and json.loads(out.decode("ascii")) == {}, (rc, out, err))
            rc, out, err = run_shell(cmd, {"hookEventName": "PreInvocation", "conversationId": "conv-mine"})
            sm = json.loads(out.decode("ascii"))["injectSteps"][0]["systemMessage"]["systemMessage"]
            check("the attached conversation's hook gets the mail", "kkkk1111" in sm, sm)
            # Nothing outside a session can start a turn in it, but an idle agy session wakes when a background command
            # ends: the attached conversation is asked to keep `notify wake` running, the others never are.
            check("with the mail comes the ask to run notify wake in the background",
                  sm.splitlines()[-1].endswith("--as t.alice notify wake") and "background" in sm.splitlines()[-1], sm)
            rc, out, err = run_shell(cmd, {"hookEventName": "SessionStart", "conversationId": "conv-mine"})
            sm = json.loads(out.decode("ascii"))["injectSteps"][0]["systemMessage"]["systemMessage"]
            check("SessionStart of the attached conversation asks for notify wake", sm.endswith("notify wake"), sm)
            rc, out, err = run_shell(cmd, {"hookEventName": "PreInvocation", "conversationId": "conv-mine"})
            check("and the model calls after it are not asked again within the hour",
                  rc == 0 and json.loads(out.decode("ascii")) == {}, (rc, out, err))
            rc, out, err = run_shell(cmd, {"hookEventName": "SessionStart", "conversationId": "conv-other"})
            check("another conversation is never asked", rc == 0 and json.loads(out.decode("ascii")) == {}, (rc, out, err))
            rc, out, err = run_shell(cmd, {"hookEventName": "Stop", "terminationReason": "NO_TOOL_CALL", "conversationId": "conv-mine"})
            got = json.loads(out.decode("ascii"))
            check("a turn that ends with no notify wake running goes on once to start it",
                  got.get("decision") == "continue" and "notify wake" in got.get("reason", ""), got)
            rc, out, err = run_shell(cmd, {"hookEventName": "Stop", "terminationReason": "NO_TOOL_CALL", "conversationId": "conv-mine"})
            check("and only once", rc == 0 and json.loads(out.decode("ascii")) == {}, (rc, out, err))
            im.write_private(os.path.join(keys, "notify", "t.alice." + hashlib.sha256(b"wake").hexdigest()[:16]),
                             "tok %d\n" % os.getpid())
            post("while the waiter runs", "llll2222")
            rc, out, err = run_shell(cmd, {"hookEventName": "PreInvocation", "conversationId": "conv-mine"})
            sm = json.loads(out.decode("ascii"))["injectSteps"][0]["systemMessage"]["systemMessage"]
            check("no ask while a notify wake runs", "llll2222" in sm and "notify wake" not in sm, sm)
            im.write_private(state_file, saved_state)

            # 8. notify off removes our entry only and silences hooks.
            rc, out = cl("notify", "off")
            with open(hooks_json, encoding="utf-8") as f:
                hj = json.load(f)
            check("notify off removes only islandmail-t.alice",
                  rc == 0 and "removed t.alice's notification hooks from " + hooks_json in out and list(hj) == ["other-tool"], (out, hj))
            post("after off", "hhhh8888")
            rc, out, err = run_shell(cmd, {"hookEventName": "PreInvocation"})
            check("opted-out hook emits {}", rc == 0 and json.loads(out.decode("ascii")) == {}, (rc, out, err))
    finally:
        srv.shutdown()

    # 9. Cross-platform command quoting & legacy notify.json compatibility unit checks.
    for bad in ('a"b', "50%", "hi!", "a^b", "a\rb", "a\nb", "a\x00b"):
        try:
            im.cmd_quote(bad)
        except im.Fail:
            continue
        raise AssertionError("cmd_quote accepted %r" % bad)
    check("cmd_quote refuses quotes, %, !, ^, NUL and line breaks", True)
    check("cmd_quote keeps spaces, & and parentheses", im.cmd_quote(r"C:\a b & (c)\py.exe") == '"C:\\a b & (c)\\py.exe"')

    saved_dir_env = os.environ.pop("ISLANDMAIL_DIR", None)
    try:
        im.MAIL = "http://127.0.0.1:8787"
        w_bare = im.antigravity_hook_command("t.alice", windows=True)
        check("Windows default command uses call prefix",
              w_bare.startswith('call "') and w_bare.endswith('" --as t.alice notify hook --harness antigravity'), w_bare)
        im.MAIL, im.DIR = "http://127.0.0.1:9", r"C:\my & keys"
        os.environ["ISLANDMAIL_DIR"] = im.DIR
        w_env = im.antigravity_hook_command("t.alice", windows=True)
        check("Windows custom URL/DIR uses set && set && call",
              w_env.startswith('set "ISLANDMAIL_URL=http://127.0.0.1:9" && set "ISLANDMAIL_DIR=C:\\my & keys" && call "'), w_env)
        u_env = im.antigravity_hook_command("t.alice", windows=False)
        check("Unix command uses shlex-quoted env prefix and --harness antigravity",
              "ISLANDMAIL_URL=http://127.0.0.1:9 " in u_env and u_env.endswith("--as t.alice notify hook --harness antigravity"), u_env)
        im.DIR = r"C:\100% keys"
        try:
            im.antigravity_hook_command("t.alice", windows=True)
        except im.Fail:
            check("Windows rejects % in key directory", True)
        else:
            raise AssertionError("accepted % in Windows key directory")
    finally:
        if saved_dir_env is None:
            os.environ.pop("ISLANDMAIL_DIR", None)
        else:
            os.environ["ISLANDMAIL_DIR"] = saved_dir_env

    print("ok: Antigravity notify hooks (%d checks, run with %s)" % (len(checks), "cmd /c" if os.name == "nt" else "sh -c"))


def pushes():
    """notify attach: mail pushed into a Codex thread through a fake app-server (a WebSocket on a unix socket) and into
    an Antigravity conversation through a fake agy, by the real detached waiter, against a fake node."""
    im = load()
    if os.name == "nt" or not hasattr(socket, "AF_UNIX"):
        print("ok: notify attach (Codex and agy pushes need unix sockets and flock: skipped)")
        return
    import fcntl
    node = Ed25519PrivateKey.generate()
    node_key = "ed25519:" + im.b64u(node.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw))
    state = {"seq": 0, "messages": []}

    def post(text, mid):
        state["seq"] += 1
        state["messages"].append({"id": mid, "seq": state["seq"], "from": "t.bob", "sub": "agent:t.bob", "to": "t.alice",
                                  "thread": "work", "kind": "message", "mode": "private", "text": text})

    class FakeNode(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            url = urllib.parse.urlsplit(self.path)
            q = dict(urllib.parse.parse_qsl(url.query))
            if url.path == "/api/stream":  # a quiet stream the node soon ends; the waiter looks again
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.end_headers()
                time.sleep(0.5)
                return
            if url.path == "/api/node":
                ts = im.canon_ts()
                sig = node.sign(("islandmail-node-proof|v1|%s|%s" % (q.get("nonce", ""), ts)).encode("utf-8"))
                body = {"node": node_key, "envelope_version": 1, "auth": ["agent-token"], "proof": {"ts": ts, "sig": im.b64u(sig)}}
            elif url.path == "/api/me":
                body = {"last_seq": state["seq"]}
            elif url.path == "/api/messages":
                body = {"messages": [m for m in state["messages"] if m["seq"] > int(q.get("after", "0"))]}
            else:
                body = {"error": "not found"}
            data = json.dumps(body).encode()
            self.send_response(200 if "error" not in body else 404)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    calls, fail = [], {"turn": 0}

    def app_server(conn):
        # The Codex app-server as the waiter meets it: answers after a notice and a ping, an error when told to fail.
        buf = b""

        def read(n):
            nonlocal buf
            while len(buf) < n:
                d = conn.recv(65536)
                if not d:
                    raise EOFError
                buf += d
            out, buf = buf[:n], buf[n:]
            return out

        def send(op, data):
            n = len(data)
            conn.sendall(bytes([0x80 | op]) + (bytes([n]) if n < 126 else b"\x7e" + n.to_bytes(2, "big") if n < 65536
                                               else b"\x7f" + n.to_bytes(8, "big")) + data)
        try:
            while b"\r\n\r\n" not in buf:
                buf += conn.recv(4096)
            buf = buf.split(b"\r\n\r\n", 1)[1]
            conn.sendall(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
            while True:
                b0, b1 = read(2)
                assert b1 & 0x80, "client frames are masked"
                n = b1 & 127
                n = int.from_bytes(read(2 if n == 126 else 8), "big") if n >= 126 else n
                mask = read(4)
                data = bytes(b ^ mask[i & 3] for i, b in enumerate(read(n)))
                if b0 & 15 == 10:
                    calls.append({"method": "pong"})
                    continue
                m = json.loads(data)
                calls.append(m)
                if "id" not in m:
                    continue
                send(1, json.dumps({"jsonrpc": "2.0", "method": "thread/status/changed", "params": {}}).encode())
                send(9, b"hi")
                if m["method"] == "turn/start" and fail["turn"]:
                    fail["turn"] -= 1
                    send(1, json.dumps({"jsonrpc": "2.0", "id": m["id"], "error": {"message": "busy"}}).encode())
                else:
                    send(1, json.dumps({"jsonrpc": "2.0", "id": m["id"], "result": {}}).encode())
        except (EOFError, OSError):
            pass
        finally:
            conn.close()

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), FakeNode)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    d = tempfile.mkdtemp(prefix="imp", dir="/tmp")  # short: a unix socket path has ~100 bytes
    sock = socket.socket(socket.AF_UNIX)
    os.makedirs(os.path.join(d, "codex", "app-server-control"))
    sock.bind(os.path.join(d, "codex", "app-server-control", "app-server-control.sock"))
    sock.listen(8)

    def accept():
        while True:
            try:
                c, _ = sock.accept()
            except OSError:
                return
            threading.Thread(target=app_server, args=(c,), daemon=True).start()
    threading.Thread(target=accept, daemon=True).start()

    keys, home, bin_dir = os.path.join(d, "keys"), os.path.join(d, "home"), os.path.join(d, "bin")
    for x in (keys, bin_dir, os.path.join(home, ".gemini", "antigravity-cli", "presence")):
        os.makedirs(x)
    agy_log = os.path.join(d, "agy.log")
    with open(os.path.join(bin_dir, "agy"), "w") as f:
        f.write("#!%s\nimport json, sys\nopen(%r, 'a').write(json.dumps(sys.argv[1:]) + '\\n')\n" % (sys.executable, agy_log))
    os.chmod(os.path.join(bin_dir, "agy"), 0o755)
    seed = Ed25519PrivateKey.generate().private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                                                      serialization.NoEncryption())
    im.DIR = keys
    im.write_private(im.ident_path("t.alice"), json.dumps({"name": "t.alice", "sub": "agent:t.alice", "seed": seed.hex()}))
    env = dict(os.environ, ISLANDMAIL_URL="http://127.0.0.1:%d" % srv.server_address[1], ISLANDMAIL_DIR=keys,
               CODEX_HOME=os.path.join(d, "codex"), HOME=home, PATH=bin_dir + os.pathsep + os.environ.get("PATH", ""))
    client = os.path.join(os.path.dirname(__file__), "..", "clients", "islandmail.py")
    pids = []

    def cl(*args):
        p = subprocess.run([sys.executable, client, "--as", "t.alice"] + list(args), env=env, capture_output=True,
                           text=True, timeout=60)
        pids.extend(int(x) for x in re.findall(r"waiter pid (\d+)", p.stdout))
        return p.returncode, p.stdout + p.stderr

    def alive(pid):
        try:
            os.waitpid(pid, os.WNOHANG)
        except ChildProcessError:
            pass
        try:
            os.kill(pid, 0)
            return True
        except OSError:
            return False

    def until(cond, secs=20):
        end = time.time() + secs
        while time.time() < end:
            if cond():
                return True
            time.sleep(0.1)
        return cond()

    turns = lambda: [c for c in calls if c.get("method") == "turn/start"]
    text = lambda c: c["params"]["input"][0]["text"]
    T1, T2, CONV = "01a25dcd-a1e5-75c1-a484-ed97acb445f4", "01a25dec-d8cf-7db2-a084-a364f372f99e", "9f3d2477-6e92-44fd-b702-627847ae3d62"
    try:
        rc, out = cl("notify", "attach", "codex", "../etc")
        assert rc == 1 and "not a thread" in out, out
        rc, out = cl("notify", "attach", "codex", T1, "--model", "x")
        assert rc == 1 and "only antigravity" in out, out
        rc, out = cl("notify", "attach", "codex", T1)
        assert rc == 0 and "attached t.alice to codex " + T1 in out, out
        post("first \u00b7 caf\u00e9", "aaaa1111")
        post("second", "bbbb2222")
        assert until(lambda: turns()), calls
        time.sleep(2)
        assert len(turns()) == 1, "two mails at once are one turn: %r" % turns()
        t = turns()[0]
        assert t["params"]["threadId"] == T1 and text(t).startswith(im.UNTRUSTED) and "aaaa1111" in text(t) \
            and "bbbb2222" in text(t) and "2 new messages" in text(t), t
        methods = [c.get("method") for c in calls]
        assert [x for x in methods if x != "pong"] == ["initialize", "initialized", "thread/resume", "turn/start"] \
            and "pong" in methods, methods
        resume = [c for c in calls if c.get("method") == "thread/resume"][0]["params"]
        assert resume == {"threadId": T1, "excludeTurns": True}, resume

        fail["turn"] = 1  # the app-server refuses once: the mail goes back and arrives on the next try, once
        post("third", "cccc3333")
        assert until(lambda: len(turns()) == 3), turns()
        time.sleep(2)
        assert [("cccc3333" in text(c)) for c in turns()[1:]] == [True, True] and len(turns()) == 3, turns()
        with open(os.path.join(keys, "notify.log")) as f:
            assert "busy" in f.read()

        rc, out = cl("notify", "attach", "codex", T2)  # a newer attach replaces the waiter
        assert rc == 0 and until(lambda: not alive(pids[0])), "the old waiter ended"
        post("fourth", "dddd4444")
        assert until(lambda: len(turns()) == 4) and turns()[3]["params"]["threadId"] == T2, turns()

        # agy: a conversation open in a session (its presence lock held) is left to that session's hooks
        lock = os.open(os.path.join(home, ".gemini", "antigravity-cli", "presence", CONV + ".lock"), os.O_RDWR | os.O_CREAT)
        fcntl.flock(lock, fcntl.LOCK_EX)
        rc, out = cl("notify", "attach", "antigravity", CONV, "--dangerously-skip-permissions")
        assert rc == 0 and until(lambda: not alive(pids[1])), out
        # ...and the session's own background `notify wake` (agy wakes an idle session when it ends) ends on new mail.
        wake = lambda: subprocess.Popen([sys.executable, client, "--as", "t.alice", "notify", "wake"], env=env,
                                        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        w1 = wake()
        time.sleep(2)
        assert w1.poll() is None, "no mail yet: it waits"
        w2 = wake()
        o2 = w2.communicate(timeout=30)[0]
        assert w2.returncode == 0 and "already running (pid %d)" % w1.pid in o2, o2
        assert w1.poll() is None, "a second one leaves the first waiting"
        post("fifth", "eeee5555")
        o1 = w1.communicate(timeout=30)[0]
        assert w1.returncode == 0 and "new mail for t.alice" in o1, o1
        time.sleep(3)
        assert not os.path.exists(agy_log), "no headless turn while a session has it open"
        with open(os.path.join(keys, "notify.log")) as f:
            assert "is open in a session: mail from eeee5555 waits" in f.read()
        os.close(lock)
        assert until(lambda: os.path.exists(agy_log), 30), "a headless turn once it is closed"
        time.sleep(1)
        runs = [json.loads(l) for l in open(agy_log)]
        assert len(runs) == 1 and runs[0][:3] == ["--conversation", CONV, "--dangerously-skip-permissions"] \
            and runs[0][3] == "-p" and "eeee5555" in runs[0][4] and runs[0][4].startswith(im.UNTRUSTED), runs
        assert len(turns()) == 4, "the Codex thread got nothing more"

        rc, out = cl("notify", "off")
        assert rc == 0 and until(lambda: not alive(pids[2])), "notify off ends the waiter"
        assert "t.alice" not in json.load(open(os.path.join(keys, "notify.json"))).get("attached", {})
    finally:
        for pid in pids:
            try:
                os.kill(pid, 9)
            except OSError:
                pass
        srv.shutdown()
        sock.close()
        shutil.rmtree(d, ignore_errors=True)
    print("ok: notify attach (Codex turns batched, retried once refused, moved by a newer attach; agy waits for an "
          "open conversation, whose notify wake ends on the mail, then one headless turn; off ends the waiter)")


def networks():
    """An identity is for one network: new ones name it, and using it on another network fails until reuse is asked."""
    im = load()
    net_a, net_b = "A" * 43, "B" * 43
    with tempfile.TemporaryDirectory() as d:
        im.DIR = os.path.join(d, "keys")
        ident = im.new_identity("t.alice", network=net_a)
        assert im._read_identity("t.alice")["networks"] == [net_a]
        im.other_network(ident, net_a)
        try:
            im.other_network(ident, net_b)
            raise AssertionError("an identity for network A was used on network B")
        except im.Fail as e:
            assert "another network" in str(e) and "--reuse-identity" in str(e), e
        im.other_network({"name": "t.old"}, net_b)  # made before per-network identities: any network
        assert "networks" not in im.new_identity("t.nonet"), "no node to ask: the node's check covers it later"
        # join checks before it spends the invite's nonce, so the refusal can be retried with --reuse-identity.
        spent = []
        im.read_invite = lambda exe, s: {"names": ["t.alice"], "network": net_b, "for_key_prefix": ""}
        im.node_exe = lambda a: "islandmail-node"
        im.owner_step = lambda *x, **k: spent.append(x)
        args = type("A", (), {"config": os.path.join(d, "none.json"), "invite": "im1x", "reuse_identity": False})()
        try:
            im.cmd_join(args)
            raise AssertionError("join reused an identity of another network")
        except im.Fail as e:
            assert "another network" in str(e) and not spent, (e, spent)
    print("ok: identities are per network; join refuses reuse before spending the invite, unless asked")


if __name__ == "__main__":
    paseto()
    local()
    show()
    reprove()
    room_wake()
    antigravity()
    pushes()
    networks()
