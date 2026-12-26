#!/usr/bin/env python3
"""What a person or an agent may well do, and what goes on around them, though nobody planned for it: the node restarts under
a `watch`, a name is typed with its @, a settings file is damaged. None of it may end in a Python error, cost a letter
or say something untrue. Host a: moss (and moss.*); host b: fern.

  python3 tests/odd_input.py --bin target/debug/currents-node --currents clients/currents.py [--workdir DIR]
"""
import argparse
import contextlib
import io
import json
import os
import signal
import socket
import subprocess
import sys
import threading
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
        rc, out = cl("current", "new", "party", "@no!name", "@reed")
        check("current new: a name that no invite can be made for is said to be one", rc == 0 and "@no!name is not on this network, and can't be invited" in out
              and "invite --name no!name" not in out and "@reed is not on this network yet; send them this invite" in out, out)
    finally:
        try:
            with open(os.path.join(where, "mail", "node", "node.pid")) as f:
                os.kill(int(f.read()), signal.SIGTERM)
        except (OSError, ValueError):
            pass


class Tools:
    """The mail tools, as a program starts them."""

    def __init__(self, net, host, name):
        self.p = subprocess.Popen([sys.executable, net.currents, "--as", name, "mcp"], env=net.env(host), stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        self.ask("initialize", {"clientInfo": {"name": "test"}})

    def line(self, raw):
        try:
            self.p.stdin.write(raw + b"\n")
            self.p.stdin.flush()
        except OSError:
            pass  # the server has ended; ask says so

    def ask(self, method, params):
        self.line(json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode())
        got = self.p.stdout.readline()
        return json.loads(got) if got else {}

    def tool(self, tool, /, **args):
        r = self.ask("tools/call", {"name": tool, "arguments": args}).get("result")
        return (r["isError"], r["content"][0]["text"]) if r else (True, "the tools ended")

    def stop(self):
        try:
            self.p.stdin.close()
        except OSError:
            pass
        self.p.wait(20)
        self.p.stdout.close()


def tools_take_what_programs_send(net):
    t = Tools(net, "a", "moss")
    failed, said = t.tool("wake_from", names="fern")
    check("one name in place of a list is that name", not failed and "Without a limit: fern." in said, said[:200])
    t.tool("wake_from", names=["all"])
    failed, said = t.tool("mute", name="fern", hours=0)
    check("to mute for no time isn't to mute for good", failed and "1 second" in said, said[:200])
    t.tool("mute", name="fern")
    failed, said = t.tool("mute", name="fern", off="true")
    check('"true" is true', not failed and "no longer muted" in said, said[:200])
    failed, said = t.tool("send", to=["fern"], text="x")
    check("what can't be is refused in words", failed and "to has to be one text" in said, said[:200])
    failed, said = t.tool("send", to="fern", text=42)
    check("a number is a text, too", not failed and "posted" in said, said[:200])
    t.line(b"\xff\xfe")
    t.line(b'{"jsonrpc":"2.0","id":7,"method":"tools/call","params":[1]}')
    t.p.stdout.readline()
    t.line(b'{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":["who"]}}')
    t.p.stdout.readline()
    failed, said = t.tool("who")
    check("a line that is no call of a tool doesn't end the tools", not failed and "fern" in said, said[:200])
    t.stop()


def names_with_an_at(net):
    for args in (("send", "--to", "@fern", "one"), ("send", "--to", "@fern, @moss", "two"), ("dm", "@fern", "three")):
        rc, out = net.client("a", *args)
        check("%s goes to fern" % " ".join(args), rc == 0 and "fern" in out, "" if rc == 0 else out)
    rc, out = net.client("a", "notify", "from", "@fern")
    check("notify from @fern", rc == 0 and "Without a limit: fern." in out, "" if rc == 0 else out)
    net.client("a", "notify", "from", "all")
    rc, out = net.client("a", "send", "--to", "", "x")
    check("to nobody: that is what it says", rc == 1 and "to whom?" in out, out)


def letters_without_an_answer(net, im):
    def said(error, files=()):
        def api(*_, **__):
            raise error
        was, im.api = im.api, api
        try:
            im.post({"name": "moss"}, "fern", "general", "x", list(files), "private")
        except Exception as e:  # noqa: BLE001 - its words are what this is about
            return str(e)
        finally:
            im.api = was
    out = said(TimeoutError("127.0.0.1:1 did not answer within 60 s"))
    check("no answer to a letter: it says that it may have gone out", "may have gone out" in out and "very same again" in out, out)
    out = said(TimeoutError("127.0.0.1:1 did not answer within 60 s"), [{"id": "x", "size": 1}])
    check("with a file: to look first", "may have gone out" in out and "currents sent" in out, out)
    out = said(im.Refused("cannot reach 127.0.0.1:1"))
    check("a node that is off took nothing", "may have" not in out, out)
    big = os.path.join(net.work, "big.bin")
    with open(big, "wb") as f:
        f.truncate(im.MAX_FILE + 1)
    rc, out = net.client("a", "send", "--to", "fern", "x", "--file", big)
    check("a file that is too large: named, with what fits", rc == 1 and "larger than 100 MiB" in out and "uploading" not in out, out)
    if hasattr(signal, "SIGSTOP"):
        began = time.time()
        net.nodes["a"].proc.send_signal(signal.SIGSTOP)
        try:
            rc, out = net.client("a", "whoami", timeout=200)
        finally:
            net.nodes["a"].proc.send_signal(signal.SIGCONT)
        check("a node that hangs is waited for once", rc == 1 and "did not answer" in out and time.time() - began < 90, "%d s: %s" % (time.time() - began, out))


def output_that_nobody_reads(net):
    for args in (("who",), ("read", "--latest", "50"), ("--help",)):
        p = subprocess.Popen([sys.executable, net.currents, *args], env=net.env("a"), stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        p.stdout.close()  # as `| true` does
        said = p.stderr.read().decode()
        p.stderr.close()
        rc = p.wait(60)
        check("%s into something that has read enough" % args[0], rc == 0 and not said, "%s %s" % (rc, said))


def text_from_stdin(net):
    def cl(raw, *args):
        p = subprocess.run([sys.executable, net.currents, *args], input=raw, env=net.env("a"), capture_output=True, timeout=60)
        return p.returncode, (p.stdout + p.stderr).decode()
    rc, out = cl(b"\xff\xfeh\x00i\x00", "send", "--to", "fern", "-")
    check("stdin in another encoding: nothing goes out, and it says why", rc == 1 and "not text in UTF-8" in out and "nothing was sent" in out, out)
    rc, out = cl("\ufeffa mark first".encode(), "send", "--to", "fern", "-")
    check("a mark that Windows puts first is no part of the letter", rc == 0 and json.loads(net.client("a", "get", out.split()[1], "--json")[1])["text"] == "a mark first", out)
    names = os.path.join(net.work, "names.txt")
    with open(names, "w", encoding="utf-16") as f:
        f.write("zinnia\n")
    rc, out = net.client("a", "invite", "--each", names, "--to", os.path.join(net.work, "invites.csv"))
    check("a list of names in another encoding is named", rc == 1 and "names.txt is not text in UTF-8" in out, out)


def disk_without_links(net, im):
    def link(*_, **__):
        raise OSError(45, "Operation not supported")
    path, was = os.path.join(net.work, "saved.txt"), os.link
    os.link = link
    try:
        im.write_private(path, b"one", create=True)
        try:
            im.write_private(path, b"two", create=True)
            second = "written over"
        except FileExistsError:
            second = "refused"
    except OSError as e:
        second = str(e)
    finally:
        os.link = was
    with open(path, "rb") if os.path.exists(path) else open(os.devnull, "rb") as f:
        got = f.read()
    check("a file is saved on a disk that knows no links, and never over another", got == b"one" and second == "refused", "%r %s" % (got, second))
    check("and nothing is left beside it", not [n for n in os.listdir(net.work) if n.startswith(".currents-")])


def damaged_files(net, im):
    home = os.path.join(net.work, "client-a")
    config = os.path.join(home, "node", "config.json")
    os.makedirs(os.path.dirname(config), exist_ok=True)

    def with_damage(path, text, *args):
        old = None
        if os.path.exists(path):
            with open(path, "rb") as f:
                old = f.read()
        im.write_private(path, text)
        try:
            return net.client("a", *args)
        finally:
            im.write_private(path, old) if old is not None else os.unlink(path)
    for text in ("{", "[]", "null", ""):
        for path, args in ((os.path.join(home, "nodes.json"), ("who",)), (net.ident("a", "moss"), ("--as", "moss", "who")), (config, ("invite", "list"))):
            rc, out = with_damage(path, text, *args)
            check("%s with %r in it is named" % (os.path.basename(path), text), rc == 1 and "Traceback" not in out and path in out, out[-300:])
    im.write_private(config, "{")
    was, im.DIR = im.DIR, home
    url = {k: os.environ.pop(k) for k in ("CURRENTS_URL", "ISLANDMAIL_URL") if k in os.environ}
    try:
        said = im.not_running("127.0.0.1:8787")
    finally:
        im.DIR = was
        os.environ.update(url)
        os.unlink(config)
    check("no node at the usual address, and a config that can't be read: it says so", config in said and "currents check" in said, said)


def watch_of_no_current(net):
    try:
        rc, out = net.client("a", "current", "watch", "moss/nosuch", timeout=20)
    except subprocess.TimeoutExpired:
        rc, out = "still waiting", ""
    check("a watch of a current that isn't there ends and says so", rc == 1 and "no current moss/nosuch" in out, "%s %s" % (rc, out))
    p = subprocess.Popen([sys.executable, net.currents, "current", "watch", "lauch"], env=net.env("a"), stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    timer = threading.Timer(20, p.kill)
    timer.start()
    said = p.stderr.readline().decode()
    timer.cancel()
    p.kill()
    p.wait()
    p.stderr.close()
    check("and of a thread that nobody has written in says that", "nobody has written in lauch yet" in said, said)


def sent_and_unread(net):
    net.client("a", "send", "--to", "fern", "the one that fern does not read")
    rc, out = net.client("a", "send", "--to", "moss", "a note to myself")
    rc, out = net.client("a", "sent", "--unread-after", "0", "--latest", "1")
    check("nothing unread among the newest: it says how far it looked", rc == 0 and "among your newest 1" in out, out)
    rc, out = net.client("a", "sent", "--unread-after", "9" * 13)
    check("more minutes than there are", rc == 1 and "Traceback" not in out and "takes minutes" in out, out[-300:])


def odd_words_around(net):
    """The command line of another program, here the shell above this command, can hold bytes that are no text."""
    if os.name == "nt":
        return
    p = subprocess.run([b"/bin/sh", b"-c", b'"$0" "$1" whoami; : caf\xe9', os.fsencode(sys.executable), os.fsencode(net.currents)],
                       env=net.env("a"), capture_output=True, timeout=60)
    check("a command under a shell with a byte that is no text", p.stdout.startswith(b"moss "), p.stderr.decode(errors="replace"))


def rotation_tried_again(net, bin_):
    """`identity rotate` that could not work leaves nothing in the way of the next try."""
    folder = os.path.join(net.work, "offline")
    os.makedirs(folder)
    first, second = os.path.join(folder, "one.json"), os.path.join(folder, "two.json")

    def cl(*args):
        return net.client("b", "identity", *args, "--bin", bin_, timeout=120)
    rc, out = cl("incept", "--next-out", first, "--no-witnesses")
    check("fern has a key event log", rc == 0, "" if rc == 0 else out)
    with open(first) as f:
        commitment = json.load(f)["commitment"]
    rc, out = net.client("b", "identity", "show")
    check("identity show names the rotation key by its commitment", commitment in out, out)
    for what, args in (("without its rotation key", ()), ("with a key that isn't it", ("--reveal", "ed25519:" + "A" * 43)),
                       ("with a file that is none", ("--rotation-key", os.path.join(net.work, "a.json")))):
        rc, out = cl("rotate", "--next-out", second, *args)
        check("a rotation %s is refused, and no key file is left" % what, rc == 1 and "Traceback" not in out and "already exists" not in out
              and not os.path.exists(second), out[-300:])
    rc, out = cl("rotate", "--next-out", second, "--rotation-key", first)
    check("then the right one works, with the same --next-out", rc == 0 and "rotated to" in out, "" if rc == 0 else out)


def log_in_any_code_page(net):
    """Windows writes files in its code page unless told otherwise; here a system whose files are ASCII stands for it."""
    if os.name != "nt" and sys.platform != "linux":
        return
    p = subprocess.run([sys.executable, "-c", "import sys, runpy; m = runpy.run_path(sys.argv[1]); m['notify_log']('caf\\u00e9 \\u4e2d \\ud83c'); print('written')",
                        net.currents], env=net.env("a", LC_ALL="C", PYTHONCOERCECLOCALE="0", PYTHONUTF8="0"), capture_output=True, timeout=60)
    check("the log of the hooks takes every letter", p.stdout.startswith(b"written"), p.stderr.decode(errors="replace")[-300:])


def take_after_as(net):
    rc, out = net.client("a", "--as", "moss", "--take", "guard", "set", "--", sys.executable, "-c", "pass")
    check("--as NAME --take before a command that takes a program", rc == 0 and "from now on each letter" in out, "" if rc == 0 else out)
    net.client("a", "guard", "off")


def what_is_so(net, im):
    rc, out = net.client("a", "current", "add", "lauch", "@fern")
    check("current add with a name that is no current says that it's open", rc == 0 and "everybody whose node trusts yours can read it" in out, out)
    was, im.owner_step = im.owner_step, lambda *_, **__: {"guests": [{"name": "fern", "state": "already"}]}
    out = io.StringIO()
    try:
        with contextlib.redirect_stdout(out):
            im.allow_guests(argparse.Namespace(yes=True))
    finally:
        im.owner_step = was
    rc, said = net.client("a", "name", "x" * 60)
    check("a name that is too long isn't called one with wrong letters", rc == 1 and "longer than 48" in said and "made of letters" not in said, said)
    check("allow --guests --yes with nobody to allow", "0 guests" not in out.getvalue() and "nothing to change" in out.getvalue(), out.getvalue())


def folder_that_is_not_there(net):
    path = os.path.join(net.work, "a.txt")
    with open(path, "w") as f:
        f.write("one")
    letter = net.client("b", "send", "--to", "moss", "a file", "--file", path)[1].split("posted ")[1].split()[0]
    rc, said = net.client("b", "download", letter, "-o", os.path.join(net.work, "nowhere", "a.txt"))
    check("download into a folder that isn't there names the folder", rc == 1 and "there is no folder" in said and "Errno" not in said, said)


def exec_that_is_no_command(net):
    for what, cmd, says in (("nothing", "", "--exec needs a command"), ("half a quotation", "'echo", "--exec can't be read as a command: No closing quotation")):
        try:
            rc, said = run_client(net.currents, net.env("a"), "watch", "--from-now", "--exec", cmd, timeout=10)
        except subprocess.TimeoutExpired:
            rc, said = "none", "it waits, and would run nothing"
        check("watch --exec with %s says so and ends" % what, rc == 1 and says in said, said)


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
        tools_take_what_programs_send(net)
        names_with_an_at(net)
        letters_without_an_answer(net, im)
        output_that_nobody_reads(net)
        text_from_stdin(net)
        disk_without_links(net, im)
        damaged_files(net, im)
        watch_of_no_current(net)
        sent_and_unread(net)
        odd_words_around(net)
        rotation_tried_again(net, a.bin)
        log_in_any_code_page(net)
        take_after_as(net)
        what_is_so(net, im)
        folder_that_is_not_there(net)
        exec_that_is_no_command(net)
    finally:
        net.stop()
    report(work)


if __name__ == "__main__":
    main()
