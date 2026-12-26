#!/usr/bin/env python3
"""Who gets what a person writes in the browser view (`currents ui --post`): moss reads there, and fern, a guest who joined
with an invite, has written private letters to moss. An answer goes to fern alone and arrives; to everybody goes only what
moss chose for everybody.

  python3 tests/page.py --bin target/debug/currents-node --currents clients/currents.py [--workdir DIR]

The page runs in Chrome without a window (CURRENTS_CHROME names another one). Where there is none, only the node's part is
tested, and it says so. With SHOTS=DIR it leaves pictures there. With PAGE=FILE Chrome gets that ui.html in place of the
one built into the node, so a change to it can be tried without a build.
"""
import base64
import hashlib
import http.client
import http.server
import json
import os
import shutil
import socket
import struct
import subprocess
import sys
import threading
import time
import zlib

from current import ui_req
from two_nodes import check, client_env, free_port, report, run_client, suite_args, wait_for

CHROMES = ["google-chrome", "google-chrome-stable", "chromium", "chromium-browser",
           "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"]


def find_chrome():
    if os.name == "nt":
        return None  # no pipes to a program there
    named = os.environ.get("CURRENTS_CHROME")
    return named or next((p for p in map(shutil.which, CHROMES) if p), None)


class Chrome:
    """A Chrome without a window, with a profile of its own, that reaches nothing but this computer. It is told what to do
    over two pipes (its file numbers 3 and 4), one JSON object after the other, each followed by a zero byte."""

    def __init__(self, exe, folder):
        (theirs_in, self.out), (self.back, theirs_out) = os.pipe(), os.pipe()
        # The shell puts the pipes where Chrome looks for them: Python can only hand them on under their own numbers.
        words = [exe, "--headless=new", "--remote-debugging-pipe", "--user-data-dir=" + folder, "--no-first-run",
                 "--no-default-browser-check", "--use-mock-keychain", "--password-store=basic", "--disable-background-networking",
                 "--disable-component-update", "--disable-sync", "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1",
                 "--window-size=1200,900"] + (["--no-sandbox"] if sys.platform == "linux" else []) + ["about:blank"]
        self.proc = subprocess.Popen(["/bin/bash", "-c", 'exec "$@" 3<&%d 4>&%d' % (theirs_in, theirs_out), "chrome", *words],
                                     pass_fds=(theirs_in, theirs_out), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                     stderr=subprocess.DEVNULL, env=dict(os.environ, HOME=folder))
        os.close(theirs_in)
        os.close(theirs_out)
        self.buf, self.n, self.said, self.session, self.target = b"", 0, [], None, None

    def call(self, method, session=None, **params):
        self.n += 1
        ask = {"id": self.n, "method": method, "params": params, **({"sessionId": session} if session else {})}
        os.write(self.out, json.dumps(ask).encode() + b"\0")
        while True:
            while b"\0" not in self.buf:
                got = os.read(self.back, 1 << 20)
                if not got:
                    raise RuntimeError("Chrome ended")
                self.buf += got
            raw, self.buf = self.buf.split(b"\0", 1)
            m = json.loads(raw)
            if m.get("method") in ("Log.entryAdded", "Runtime.exceptionThrown", "Runtime.consoleAPICalled"):
                self.said.append(json.dumps(m["params"])[:300])
            if m.get("id") == self.n:
                if "error" in m:
                    raise RuntimeError("%s: %s" % (method, m["error"]))
                return m["result"]

    def open(self, url, first=""):
        self.target = self.call("Target.createTarget", url="about:blank")["targetId"]
        self.session = self.call("Target.attachToTarget", targetId=self.target, flatten=True)["sessionId"]
        for part in ("Page", "Runtime", "Log"):
            self.call(part + ".enable", self.session)
        self.call("Page.addScriptToEvaluateOnNewDocument", self.session, source="window.refused = []; document.addEventListener("
                  "'securitypolicyviolation', e => refused.push(e.violatedDirective + ' ' + e.blockedURI));" + first)
        self.call("Page.navigate", self.session, url=url)
        # Until then the tab has the empty document that it began with.
        if not self.until("location.href !== 'about:blank' && document.readyState === 'complete'"):
            raise RuntimeError("the page did not load")

    def js(self, code):
        r = self.call("Runtime.evaluate", self.session, expression=code, returnByValue=True)
        if "exceptionDetails" in r:
            raise RuntimeError(json.dumps(r["exceptionDetails"])[:400])
        return r["result"].get("value")

    def until(self, code, timeout=20):
        return wait_for(lambda: self.js(code), timeout=timeout, every=0.2)[0]

    def click(self, node):
        at = self.js("(() => { const n = %s; if (!n) return null; n.scrollIntoView({ block: 'center' }); "
                     "const b = n.getBoundingClientRect(); return [b.x + b.width / 2, b.y + b.height / 2]; })()" % node)
        if at:  # the mouse goes there first: Reply shows only under it
            self.call("Input.dispatchMouseEvent", self.session, type="mouseMoved", x=at[0], y=at[1])
        for kind in ("mousePressed", "mouseReleased") if at else ():
            self.call("Input.dispatchMouseEvent", self.session, type=kind, x=at[0], y=at[1], button="left", clickCount=1)
        return bool(at)

    def write(self, text):
        self.click("document.querySelector('#main textarea')")
        self.call("Input.insertText", self.session, text=text)

    def shot(self, name):
        if os.environ.get("SHOTS"):
            r = self.call("Page.captureScreenshot", self.session, format="png")
            with open(os.path.join(os.environ["SHOTS"], name + ".png"), "wb") as f:
                f.write(base64.b64decode(r["data"]))

    def stop(self):
        self.proc.terminate()
        try:
            self.proc.wait(10)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait()
        os.close(self.out)
        os.close(self.back)


def page_from(path, api):
    """A server that gives out the ui.html at PATH, with a policy as the node's, and hands the page's calls to the node.
    Its port."""
    class Hand(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            with open(path, encoding="utf-8") as f:
                text = f.read()
            script, style = (base64.b64encode(hashlib.sha256(text.split("<%s>" % t)[1].split("</%s>" % t)[0].encode()).digest()).decode()
                             for t in ("script", "style"))
            self.answer(200, text.encode(), {"Content-Type": "text/html; charset=utf-8", "Content-Security-Policy":
                        "default-src 'none'; script-src 'sha256-%s'; style-src 'sha256-%s'; img-src blob:; worker-src blob:; frame-src blob:; "
                        "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'" % (script, style)})

        def do_POST(self):
            node = http.client.HTTPConnection("127.0.0.1", api, timeout=300)
            node.request("POST", self.path, self.rfile.read(int(self.headers["Content-Length"])), {"Content-Type": "application/octet-stream"})
            r = node.getresponse()
            self.answer(r.status, r.read(), {})

        def answer(self, status, data, head):
            self.send_response(status)
            for k, v in {**head, "Content-Length": str(len(data)), "Cache-Control": "no-store"}.items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(data)

    web = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Hand)
    threading.Thread(target=web.serve_forever, daemon=True).start()
    return web.server_port


class Desk:
    """moss at the page: CHROME, the clients (CL) of moss and of heron and basil on the same computer, moss's link."""

    def __init__(self, chrome, cl, url, work):
        self.chrome, self.cl, self.url, self.work = chrome, cl, url, work
        self.js, self.until, self.click = chrome.js, chrome.until, chrome.click
        self.mark = "-%d" % (time.time() % 1e6)

    def new(self, name):
        """A thread's name that no earlier run at the same node has used."""
        return name + self.mark

    def open(self, url=None, first=""):
        before, self.chrome.target = self.chrome.target, None
        self.chrome.open(url or self.url, first)
        if before:
            self.chrome.call("Target.closeTarget", targetId=before)
        return self.until("!!S.okAt && (S.loaded || !S.cur)")

    def again(self):
        """The same tab, loaded anew."""
        self.js("window.before = 1")
        self.chrome.call("Page.reload", self.chrome.session)
        return self.until("!window.before && document.readyState === 'complete' && typeof S === 'object' && !!S.okAt && (S.loaded || !S.cur)")

    def letter(self, who, thread, text, *files):
        rc, out = self.cl(who, "send", "--to", "moss", "--thread", thread, text, *[x for f in files for x in ("--file", f)])
        if rc:
            check("%s writes in %s" % (who, thread), False, out[-300:])

    def file(self, name, data):
        folder = os.path.join(self.work, "desk")
        os.makedirs(folder, exist_ok=True)
        with open(os.path.join(folder, name), "wb") as f:
            f.write(data if isinstance(data, bytes) else data.encode())
        return os.path.join(folder, name)

    def row(self, name):
        return "[...document.querySelectorAll('#list .conv')].find(b => b.querySelector('.n').textContent === %s)" % json.dumps(name)

    def thread(self, name, text=""):
        self.until("!!" + self.row(name))
        self.click(self.row(name))
        got = self.until("S.loaded && !!V && V.head.querySelector('b').textContent === %s && V.msgs.innerText.includes(%s)" % (json.dumps(name), json.dumps(text)))
        return got or check("the page opens %s" % name, False, self.js("document.getElementById('main').innerText")[:300])

    def attach(self, *paths):
        root = self.chrome.call("DOM.getDocument", self.chrome.session)["root"]["nodeId"]
        pick = self.chrome.call("DOM.querySelector", self.chrome.session, nodeId=root, selector="#main .compose input[type=file]")["nodeId"]
        self.chrome.call("DOM.setFileInputFiles", self.chrome.session, nodeId=pick, files=list(paths))

    def key(self, key, code=0, **more):
        for kind in ("keyDown", "keyUp"):
            self.chrome.call("Input.dispatchKeyEvent", self.chrome.session, type=kind, key=key, code=key, windowsVirtualKeyCode=code, **more)

    def type(self, text):
        self.chrome.call("Input.insertText", self.chrome.session, text=text)

    def size(self, w=1200, h=900, touch=False):
        self.chrome.call("Emulation.setDeviceMetricsOverride", self.chrome.session, width=w, height=h, deviceScaleFactor=1, mobile=touch)
        self.chrome.call("Emulation.setTouchEmulationEnabled", self.chrome.session, enabled=touch, maxTouchPoints=1)
        time.sleep(0.3)


# What was wrong once in the page, one function each, with moss at an open page.

def whose_mail(d):
    d.open()
    got = d.js("[document.title, document.getElementById('brandme').innerText]")
    check("the page and its tab say whose mail it is", got == ["Mail of moss"] * 2, got)
    d.size(320, 600, True)
    d.js("V && closeCurrent()")
    check("  on a phone, too, whole", d.js("(() => { const e = document.getElementById('brandme'); return e.innerText === 'Mail of moss' && e.offsetWidth > 50 && "
                                           "e.scrollWidth <= e.clientWidth; })()"))
    d.size()


def short_names(d):
    d.cl("moss", "current", "new", "shed", "@heron")
    d.cl("heron", "current", "new", "pond", "@moss")
    d.cl("moss", "current", "accept", "heron/pond")
    d.cl("moss", "current", "new", "well", "@heron")
    d.letter("heron", "well", "a thread that has the name of moss's current")
    d.open()
    d.until("!!%s && !!%s" % (d.row("well"), d.row("heron/pond")))
    names = "[...document.querySelectorAll('#list .n')].map(n => [n.textContent, n.title])"
    got = d.js(names)
    check("a current of one's own stands without one's name, the whole name in its title", ["shed", "moss/shed"] in got, got)
    check("somebody else's keeps it", ["heron/pond", "heron/pond"] in got, got)
    check("and both keep the whole name where two would read the same", ["moss/well", "moss/well"] in got and ["well", "well"] in got, got)
    d.thread("shed")
    d.js("navigator.clipboard; window.took = null; getSelection().selectAllChildren(V.head.querySelector('b')); "
         "V.head.querySelector('b').addEventListener('copy', e => took = e.clipboardData.getData('text/plain')); document.execCommand('copy')")
    got = d.js("[V.head.querySelector('b').title, took, S.cur, V.c.ta.placeholder]")
    check("the open thread, too; copied, it is the whole name", got == ["moss/shed", "moss/shed", "moss/shed", "Message shed"], got)
    d.js("findEl.value = 'moss/sh'; renderList()")
    check("and the whole name finds it", d.js("[...document.querySelectorAll('#list .n')].map(n => n.textContent)") == ["shed"])


def what_is_written(d):
    """What is written goes where it was written, and stays until it is sent."""
    oats, barley = d.new("oats"), d.new("barley")
    d.letter("heron", oats, "about the oats")
    d.letter("basil", barley, "about the barley")
    d.open()
    d.thread(oats, "about the oats")
    d.chrome.write("only for heron")
    d.attach(d.file("oats.txt", "oats"))
    # The file takes a moment, and moss looks into another thread meanwhile.
    d.js("window.real = call; window.held = []; call = (p, b) => p === '/ui/api/files' && b ? new Promise((ok, no) => held.push(() => real(p, b).then(ok, no))) : real(p, b); 1")
    d.click("document.querySelector('#main .compose .btn')")
    check("a file is on its way", d.until("held.length === 1"))
    d.thread(barley, "about the barley")
    d.js("held.splice(0).forEach(f => f()); call = real; 1")
    time.sleep(6)
    d.thread(oats, "about the oats")
    check("what was written in one thread goes there, whatever is open when it goes out", d.until("V.msgs.innerText.includes('only for heron')", 8),
          [n for n in (oats, barley) if d.thread(n) and d.until("V.msgs.innerText.includes('only for heron')", 5)])
    d.thread(oats, "about the oats")
    d.chrome.write("a long thought")
    d.thread(barley, "about the barley")
    check("the list says where something is not sent yet", d.until("(%s || {}).innerText.includes('Not sent yet: a long thought')" % d.row(oats), 4))
    d.thread(oats, "about the oats")
    check("it stands there when one comes back", d.js("V.c.ta.value") == "a long thought", d.js("V.c.ta.value"))
    d.again()
    check("and when the page was loaded again", d.until("S.loaded && V.c.ta.value === 'a long thought'", 8) and "Answer heron" in d.js("V.c.rep.innerText"), d.js("V && V.c.ta.value"))
    d.js("V.c.ta.focus(); window.slow = null; window.real = call; call = (p, b) => p === '/ui/api/messages' && b ? new Promise((ok, no) => slow = () => real(p, b).then(ok, no)) : real(p, b); 1")
    d.click("document.querySelector('#main .compose .btn')")
    d.until("!!slow")
    d.chrome.write(" and one more")
    d.js("slow && slow(); call = real; 1")
    check("what is typed while the last goes out stays", d.until("V.msgs.innerText.includes('a long thought') && V.c.ta.value === ' and one more'", 8), d.js("V.c.ta.value"))
    d.js("V.c.ta.value = ''; V.c.keep && V.c.keep()")


def fits(d):
    """Nothing in a letter makes the thread wider than the window."""
    wide, name = d.new("wide"), "a-name-for-a-file-in-which-somebody-wrote-down-every-word-that-came-to-mind-that-morning.txt"
    table = "| " + " | ".join("column%d" % i for i in range(14)) + " |\n" + "|---" * 14 + "|\n| " + " | ".join("value%d" % i for i in range(14)) + " |"
    d.letter("heron", wide, "beds\n\n%s\n\n%s\n\n```\n%s\n```" % (table, "x" * 600, "water " * 90), d.file(name, "x"))
    d.open()
    for w, h, touch in ((1200, 900, False), (320, 560, True)):
        d.size(w, h, touch)
        d.js("V && closeCurrent()")
        d.thread(wide, "beds")
        got = d.js("[V.scroll.scrollWidth - V.scroll.clientWidth, document.documentElement.scrollWidth - innerWidth, "
                   "Math.max(...[...V.msgs.querySelectorAll('*')].filter(e => !e.closest('.wide, pre')).map(e => e.getBoundingClientRect().right)) - innerWidth]")
        check("a wide table, a long word, code and a long file name fit at %d pixels" % w, got[:2] == [0, 0] and got[2] <= 0, got)
        tall = d.js("V.msgs.querySelector('th').getBoundingClientRect().height")
        check("  and the table's words stay whole", tall < 40, tall)
    d.js("closeCurrent()")
    time.sleep(0.2)
    got = d.js("(() => { const c = document.createElement('canvas').getContext('2d'); c.font = getComputedStyle(findEl).font; const s = getComputedStyle(findEl); "
               "return findEl.clientWidth - parseFloat(s.paddingLeft) - parseFloat(s.paddingRight) - c.measureText(findEl.placeholder).width; })()")
    check("the search field says all that it is for", got >= 0, got)
    got = d.js("(() => { const s = whoEl.cloneNode(true); s.style.flex = 'none'; s.style.width = 'max-content'; whoEl.after(s); const w = [whoEl.offsetWidth, s.offsetWidth]; s.remove(); return w; })()")
    check("and the choice beside it, too", got[0] >= got[1], got)
    d.size()


def as_written(d):
    """A letter's text comes out as it was meant, and no text stops the page."""
    d.open()
    d.js("window.as = s => { const b = document.createElement('div'); renderText(b, s); return b; }; 1")
    got = d.js("[...as('1. dig\\n\\n2. sow\\n\\n```\\nwater\\n```\\n\\n3. wait\\n7. eat').querySelectorAll('li')].map(l => l.value)")
    check("steps keep their numbers over a gap and over code", got == [1, 2, 3, 7], got)
    got = d.js("[...as('- fruit\\n  - apple\\n    - red\\n  - pear\\n- nuts').querySelectorAll('li')].map(l => l.style.marginInlineStart)")
    check("a list in a list stands further in", got[0] == got[4] == "" and got[1] == got[3] != "" and got[2] not in got[:2], got)
    got = d.js("[as('look into __init__.py and a__b__c, __this one__').innerText, plain('snake_case, C# and 2 > 1, **so** *it* is `x`')]")
    check("names with underscores stay what they are, in the list, too", got == ["look into __init__.py and a__b__c, this one", "snake_case, C# and 2 > 1, so it is x"], got)
    for what, text in (("brackets", "'['.repeat(1e5)"), ("links without an end", "'[a](https://x'.repeat(7000)"), ("dots", "'https://' + '.'.repeat(99000) + 'x'"),
                       ("dots after a name", "'@a' + '.'.repeat(99000) + 'x'"), ("blanks below a table's head", "'| a |\\n' + ' '.repeat(99000) + 'x'"),
                       ("stars", "'*a '.repeat(33000)"), ("bars", "'| a |\\n|' + '---|'.repeat(24000) + 'x'"), ("ticks", "'`a\\n'.repeat(33000)")):
        got = d.js("(() => { const t = performance.now(); as(%s); plain(%s); return performance.now() - t; })()" % (text, text))
        check("a letter of nothing but %s does not hold the page up" % what, got < 1000, "%d ms" % got)


def right_to_left(d):
    d.open()
    d.js("window.lay = s => { const b = el('div', 'text'); b.style.width = '400px'; renderText(b, s); document.body.append(b); return b; }; "
         "window.gap = e => { const r = document.createRange(); r.selectNodeContents(e); const a = r.getBoundingClientRect(), b = e.getBoundingClientRect(); return [a.left - b.left, b.right - a.right].map(Math.round); }; 1")
    peace, garden = "\u05e9\u05dc\u05d5\u05dd", "\u05d2\u05df"
    got = d.js("(() => { const b = lay(%s); return [gap(b.querySelector('p')), gap(b.querySelector('li')), getComputedStyle(b.querySelector('ul')).direction]; })()"
               % json.dumps("%s, %s!\n\n- %s" % (peace, garden, garden)))
    check("Hebrew begins at the right, its lists, too", got[0][1] == 0 and got[0][0] > 100 and got[1][1] == 0 and got[2] == "rtl", got)
    got = d.js("(() => { const b = lay('hello, garden'); return gap(b.querySelector('p')); })()")
    check("English still at the left", got[0] == 0, got)
    check("the field turns with what is typed", d.js("getComputedStyle((V && V.c.ta) || document.body).direction") == "ltr"
          and d.js("V.c.ta.value = %s; getComputedStyle(V.c.ta).direction" % json.dumps(peace)) == "rtl")
    d.js("V.c.ta.value = ''; 1")


def odd_files(d):
    """Files that cannot go out say so by name before anything is sent; those that come in broken say that, too."""
    odd = d.new("odd")
    d.letter("heron", odd, "look", d.file("broken.png", "no picture"), d.file("inches.csv", 'what,wide\npipe,5" or so\nrope,"2, or 3"\n'),
             d.file("long.log", "\n".join("line %d" % i for i in range(20007))), d.file("rows.csv", "n\n" + "\n".join(map(str, range(5003)))))
    d.open()
    d.thread(odd, "look")
    d.js("V.scroll.scrollTop = 1e6; 1")
    check("a picture that is none leaves only its card", d.until("!document.querySelector('#main .pic')") and d.js("document.querySelectorAll('#main .fcard').length") == 4)
    card = "[...document.querySelectorAll('#main .fcard')].find(x => x.innerText.includes(%s))"
    shut = "document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape' }))"
    for name, words, what in (("broken.png", "not a picture", "opened, it says so"), ("inches.csv", '5" or so', "a table with inches in it"),
                              ("long.log", "7 more lines are in the file", "a long file says that there is more"), ("rows.csv", "4 more rows are in the file", "a long table, too")):
        d.click(card % json.dumps(name))
        got = d.until("(document.querySelector('.reader .body') || { innerText: '' }).innerText.includes(%s)" % json.dumps(words))
        check(what, got, d.js("(document.querySelector('.reader .body') || { innerText: '' }).innerText.slice(0, 200)"))
        if name == "inches.csv":
            check("  has all its cells", d.js("document.querySelectorAll('.reader td').length") == 4)
        d.js(shut)
    names = ["f%d.txt" % i for i in range(11)]
    d.attach(*[d.file(n, "x") for n in names], d.file("empty.txt", ""), d.file("big.bin", b"\0" * ((16 << 20) + 1)))
    d.until("!!document.querySelector('.staged .chip')")
    got = d.js("[document.querySelectorAll('.staged .chip').length, V.c.note.innerText]")
    check("ten files go with a letter; what is too much, empty or too big says so by name", got[0] == 10 and all(x in got[1] for x in ("f10.txt is one", "empty.txt is empty", "big.bin is over 16.0 MB")), got)
    d.js("[...document.querySelectorAll('.staged .chip button')].forEach(() => document.querySelector('.staged .chip button').click())")
    d.attach(d.file("full.bin", os.urandom(16 << 20)))
    d.until("!!document.querySelector('.staged .chip')")
    d.click("document.querySelector('#main .compose .btn')")
    got = d.until("[...document.querySelectorAll('#main .fcard')].some(c => c.innerText.includes('full.bin') && c.innerText.includes('16.0 MB'))", 60)
    check("a file of just 16 MB goes out", got, d.js("V.c.note.innerText"))


def picture(n, w=1, h=1):
    """A grey picture, another one for each N."""
    part = lambda t, x: struct.pack(">I", len(x)) + t + x + struct.pack(">I", zlib.crc32(t + x))  # noqa: E731
    return (b"\x89PNG\r\n\x1a\n" + part(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 0, 0, 0, 0)) + part(b"tEXt", b"n\0%d" % n)
            + part(b"IDAT", zlib.compress((b"\0" + bytes([n % 256]) * w) * h)) + part(b"IEND", b""))


def nobody_waits(d):
    """Neither many pictures nor a call that went nowhere keep the page from what somebody does there."""
    many, next_door = d.new("many"), d.new("next-door")
    d.letter("heron", many, "a day at the lake", *[d.file("p%d.png" % i, picture(int(d.mark[1:]) + i)) for i in range(10)])
    d.letter("heron", next_door, "come over")
    d.open(first="const real = window.fetch; window.lost = 0; window.way = 'ok'; window.fetch = (u, o) => way === 'ok' ? real(u, o) : way === 'off' ? Promise.reject(new TypeError('no')) "
                 ": new Promise((ok, no) => { lost++; if (o.signal) o.signal.addEventListener('abort', () => no(new DOMException('late', 'AbortError'))); });")
    d.thread(many, "a day at the lake")
    d.click("document.querySelector('#main .filesbtn')")
    d.until("document.querySelectorAll('.reader .tile').length === 10")
    d.js("document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape' }))")
    t = time.time()
    d.click(d.row(next_door))
    got = d.until("S.loaded && V.msgs.innerText.includes('come over')", 40)
    check("ten pictures on their way do not hold up the next thread", got and time.time() - t < 6, "%.1fs" % (time.time() - t))
    d.js("PATIENCE = 2000; way = 'lost'; 1")
    check("calls get lost, as when the computer slept", d.until("lost > 5", 25))
    d.js("way = 'ok'; 1")
    d.letter("heron", next_door, "are you awake?")
    check("afterwards new mail comes again", d.until("V.msgs.innerText.includes('are you awake?')", 20))
    d.js("way = 'off'; 1")
    d.click(d.row(many))
    check("a thread that is opened while the node is away says so", d.until("V.msgs.innerText.includes('the node does not answer')", 10), d.js("V.msgs.innerText"))
    d.js("way = 'ok'; 1")
    check("and opens when it is back", d.until("S.loaded && V.msgs.innerText.includes('a day at the lake')", 10), d.js("V.msgs.innerText"))
    d.js("way = 'off'; 1")
    d.chrome.write("is anybody there?")
    d.click("document.querySelector('#main .compose .btn')")
    check("a letter that finds nobody stays in the field, and that is said in plain words", d.until("V.c.note.innerText.includes('The node does not answer')", 10)
          and d.js("V.c.ta.value") == "is anybody there?", d.js("V.c.note.innerText"))
    d.js("V.c.ta.value = ''; V.c.keep && V.c.keep(); way = 'ok'; 1")
    d.js("Object.defineProperty(document, 'hidden', { value: true, configurable: true }); 1")
    d.letter("heron", many, "while you were elsewhere")
    d.until("V.msgs.innerText.includes('while you were elsewhere')")
    unread = "(S.currents.find(r => r.id === %s) || {}).unread" % json.dumps(many)
    d.until("%s === 1" % unread, 15)
    d.js("delete document.hidden; 1")
    check("what came while the page was out of sight counts as read when moss looks again", d.until("%s === 0" % unread, 15), d.js(unread))


def ways_back(d):
    """The browser's Back goes one step back in the page, and a new link opens in the same tab."""
    here, there = d.new("here"), d.new("there")
    d.letter("heron", here, "I am here", d.file("note.txt", "a note"))
    d.letter("heron", there, "I am there")
    d.open()
    d.size(390, 700, True)
    d.js("V && closeCurrent(); window.mine = 1")
    back = "history.back(); 1"
    side = "getComputedStyle(document.querySelector('.side')).display !== 'none'"
    d.thread(here, "I am here")
    d.js(back)
    check("on a phone, Back leads from a thread to the list", d.until("window.mine === 1 && !S.cur && %s" % side, 5))
    if not d.js("window.mine === 1"):
        d.open()
        d.size(390, 700, True)
        d.js("V && closeCurrent()")
    d.thread(here, "I am here")
    d.click("document.querySelector('#main .fcard')")
    d.until("!!document.querySelector('.reader .src')")
    d.js(back)
    check("from an open file to its thread", d.until("window.mine === 1 && !document.querySelector('.reader') && S.cur === %s" % json.dumps(here), 5))
    d.js("(document.querySelector('.back') || {click() {}}).click()")
    check("the arrow in the page does as Back does", d.until("!S.cur && %s" % side, 5))
    d.size()
    d.thread(here, "I am here")
    d.thread(there, "I am there")
    d.js(back)
    check("on a wide screen, to the thread before", d.until("window.mine === 1 && S.cur === %s && V.msgs.innerText.includes('I am here')" % json.dumps(here), 8))
    d.chrome.write("half a sentence")
    d.click("document.querySelector('#main .fcard')")
    d.until("!!document.querySelector('.reader .src')")
    d.js("C.id = new Uint8Array(16); 1")
    d.until("!!document.querySelector('.gate')")
    got = d.js("[document.querySelector('.gate').innerText, document.elementFromPoint(innerWidth / 2, innerHeight / 2).closest('.gate') !== null]")
    check("when the link has expired, that stands over all, with the command for another one like it", got[1] and "currents ui --post" in got[0] and "CONFIG" not in got[0], got)
    new = d.cl("moss", "ui", "--post")[1].split()[0].split("#")[1]
    d.js("window.before = 1; location.hash = %s; 1" % json.dumps(new))
    got = d.until("!window.before && document.readyState === 'complete' && typeof S === 'object' && !!S.okAt && !document.querySelector('.gate')", 15)
    check("the new link works in the same tab", got)
    if got:
        d.thread(here, "I am here")
    check("and what was half written is there", got and d.js("V.c.ta.value") == "half a sentence", d.js("V && V.c && V.c.ta.value"))
    d.js("V && V.c && (V.c.ta.value = '', V.c.keep && V.c.keep()); 1")
    d.chrome.said.clear()  # the refusal of the old link


def without_a_mouse(d):
    """All of it by keyboard, and for whoever hears the page instead of seeing it."""
    keys, other = d.new("keys"), d.new("other")
    d.letter("heron", keys, "press me", d.file("a.txt", "file a"), d.file("b.txt", "file b"))
    d.letter("heron", other, "another one")
    d.open()
    d.thread(keys, "press me")
    d.js("document.querySelector('.back').focus(); document.activeElement.blur(); V.head.tabIndex = -1; V.head.focus(); 1")
    seen = []
    for _ in range(8):
        d.key("Tab", 9)
        seen.append(d.js("[document.activeElement.className, getComputedStyle(document.activeElement).opacity, document.activeElement.getAttribute('aria-label') || document.activeElement.innerText]"))
        if seen[-1][0] == "rep":
            break
    check("Reply is reached with the Tab key, shows then, and says to what", seen[-1][:2] == ["rep", "1"] and seen[-1][2] == "Reply to heron: press me", seen)
    d.key("Enter", 13, text="\r")
    check("  Enter there goes to the field, which says to whom one answers", d.until("document.activeElement === V.c.ta", 3)
          and "Replying to heron: press me" in (d.js("(document.getElementById(V.c.ta.getAttribute('aria-describedby')) || {}).innerText") or ""))
    d.js("document.querySelector('#main .fcard').focus(); 1")
    d.key("Enter", 13, text="\r")
    d.until("!!document.querySelector('.reader .src')")
    got = d.js("(() => { const r = document.querySelector('.reader .sheet'); return [r.getAttribute('role'), r.getAttribute('aria-label'), r.contains(document.activeElement)]; })()")
    check("an open file is a window of its own, with its name, and has the focus", got == ["dialog", "a.txt", True], got)
    held = []
    for _ in range(9):
        d.key("Tab", 9)
        held.append(d.js("document.activeElement === document.body || !!document.activeElement.closest('.reader')"))
    check("  the Tab key stays in it", all(held), held)
    d.key("ArrowRight", 39, modifiers=1)
    check("  Alt and an arrow are the browser's, not the next file's", d.js("document.querySelector('.reader .rh b').textContent") == "a.txt")
    d.key("Escape", 27)
    check("  and Escape leads back to where one was", d.until("!document.querySelector('.reader') && document.activeElement.classList.contains('fcard')", 3),
          d.js("document.activeElement.className"))
    d.click("document.querySelector('#main .filesbtn')")
    d.click("document.querySelectorAll('.reader .tile')[1]")
    d.until("!!document.querySelector('.reader .src')")
    d.js("window.asked = document.querySelector('.reader .nav a'); queue('/ui/api/ping'); 1")
    got = d.js("(() => { const p = document.querySelector('.reader .nav a'); const s = [...document.querySelectorAll('.reader .nav button')].find(b => b.textContent.includes('prev')); s.click(); "
               "const h = p.getAttribute('href'); return p.hidden || (h || '').startsWith('blob:'); })()")
    check("Download is there only when there is something to load down", got)
    d.key("Escape", 27)
    row = d.row(other)
    d.js("%s.focus(); 1" % row)
    d.letter("heron", other, "it moves up")
    d.until("%s.innerText.includes('it moves up')" % row)
    check("a thread that moves up in the list keeps the focus", d.js("document.activeElement === %s" % row))
    check("the list says which thread is open", d.js("%s.getAttribute('aria-current')" % d.row(keys)) == "true")
    bare = d.js("[...document.querySelectorAll('button, input:not([type=file]), select, textarea, nav')].filter(e => !e.closest('[hidden]') && !(e.getAttribute('aria-label') || e.innerText.trim())).map(e => e.outerHTML.slice(0, 90))")
    check("everything that can be pressed or filled in has a name", not bare, bare)


def on_a_phone(d):
    phone = d.new("phone")
    d.letter("heron", phone, "\n\n".join("line %d" % i for i in range(60)) + "\n\nthe last line")
    d.open()
    d.size(390, 700, True)
    d.js("V && closeCurrent(); 1")
    d.thread(phone, "the last line")
    d.chrome.write("one")
    d.key("Enter", 13, text="\r")
    d.type("two")
    time.sleep(3)
    check("Enter on a phone's keyboard begins a new line", d.js("V.c.ta.value") == "one\ntwo", d.js("[V.c.ta.value, V.c.note.innerText]"))
    below = "V.scroll.scrollHeight - V.scroll.clientHeight - V.scroll.scrollTop"
    d.type("\n3\n4\n5\n6")
    time.sleep(0.3)
    check("the last letter stays in sight while the field grows", d.js(below) < 2, d.js(below))
    d.size(390, 420, True)
    check("and when the keyboard takes its room", d.js(below) < 2, d.js(below))
    # An iPhone's keyboard lies over the page; only visualViewport tells.
    d.size(390, 700, True)
    d.js("Object.defineProperty(visualViewport, 'height', { value: 380, configurable: true }); visualViewport.dispatchEvent(new Event('resize')); 1")
    time.sleep(0.3)
    got = d.js("[V.c.wrap.getBoundingClientRect().bottom, %s]" % below)
    check("the field stands above a keyboard that lies over the page", got[0] <= 380 and got[1] < 2, got)
    d.js("delete visualViewport.height; visualViewport.dispatchEvent(new Event('resize')); V.c.ta.value = ''; V.c.keep && V.c.keep(); closeCurrent(); 1")
    got = d.js("[...document.querySelectorAll('.side input, .side select')].map(e => parseFloat(getComputedStyle(e).fontSize))")
    check("no field is so small that an iPhone zooms in on it", min(got) >= 16, got)
    d.size()


def stays_put(d):
    """What somebody reads does not move away while older letters, pictures or a new day arrive."""
    old = d.new("old")
    d.letter("heron", old, "the first of all")
    d.letter("heron", old, "a tall picture", d.file("tall.png", picture(int(d.mark[1:]), 40, 300)))
    for i in range(8):
        d.letter("heron" if i % 2 else "basil", old, "\n\n".join("part %d of letter %d" % (k, i) for k in range(9)))
    d.open()
    # The page asks for few, so that there are older ones to ask for.
    d.js("window.real = call; call = (p, b, l) => real(p.replace('limit=200', 'limit=3'), b, l); V && closeCurrent(); 1")
    d.thread(old, "letter 7")
    place = "[...V.msgs.querySelectorAll('.msg p')].find(p => p.textContent === 'part 4 of letter 5').getBoundingClientRect().top"
    d.js("V.scroll.scrollTop = 0; 1")
    time.sleep(0.3)
    a = d.js(place)
    d.click("V.more")
    b = d.until("V.msgs.innerText.includes('letter 2')") and d.js(place)
    check("older letters come above what one reads, and it stays where it is", b and abs(a - b) < 2, (a, b))
    d.js("window.go = null; const f = fileData; fileData = (id, l) => new Promise(ok => go = () => ok(f(id, l))); 1")
    while d.js("S.more"):
        n = d.js("S.msgs.length")
        d.click("V.more")
        d.until("S.msgs.length > %d" % n)
    past = "V.scroll.scrollTop += document.querySelector('#main .pic').getBoundingClientRect().top - V.scroll.getBoundingClientRect().top + %d; 1"
    d.js(past % 200)
    d.until("!!go")
    d.js(past % 60)
    time.sleep(0.3)
    first = "[...V.msgs.querySelectorAll('.msg p')].find(p => p.textContent === 'part 4 of letter 0').getBoundingClientRect().top"
    a = d.js(first)
    d.js("go(); 1")
    d.until("document.querySelector('#main .pic').naturalHeight === 300 && document.querySelector('#main .pic').offsetHeight > 200")
    b = d.js(first)
    check("a picture above it does not push it down", abs(a - b) < 3, (a, b))
    d.js("window.Then = Date; Date = class extends Then { constructor(...a) { if (a.length) super(...a); else super(Then.now() + 864e5); } }; 1")
    got = d.until("[...V.msgs.querySelectorAll('.day')].at(-1).textContent === 'Yesterday'", 10)
    check("after midnight, Today is Yesterday", got, d.js("[...V.msgs.querySelectorAll('.day')].map(x => x.textContent)"))


def begun(d):
    """A new conversation, and files dropped or pasted."""
    club, near = d.new("club"), d.new("near")
    d.letter("heron", near, "over here")
    d.open()
    d.until("!!%s" % d.row(near))
    d.click("document.getElementById('new')")
    d.type("heron, basil, nobody.here")
    d.chrome.write("shall we meet?")
    d.thread(near, "over here")
    d.click("document.getElementById('new')")
    got = d.js("[document.querySelector('#main .to').value, document.querySelector('#main textarea').value]")
    check("a conversation that was begun is there when one comes back", got == ["heron, basil, nobody.here", "shall we meet?"], got)
    d.js("document.querySelector('#main .to').value = 'heron, basil, nobody.here'; document.querySelector('#main textarea').value = 'shall we meet?'; "
         "document.querySelector('#main .rname').value = %s; window.alerts = 0; alert = () => alerts++; window.real = call; window.no = 1; "
         "call = (p, b, l) => p === '/ui/api/messages' && b && no-- > 0 ? Promise.reject(new Error('not now')) : real(p, b, l); 1" % json.dumps(club))
    send, note = "document.querySelector('#main .compose .btn')", "document.querySelector('#main .note').innerText"
    d.click(send)
    d.until("%s.includes('not now')" % note)
    d.click(send)
    check("a group whose first letter did not go out gets it the second time", d.until("S.cur === %s && V.msgs.innerText.includes('shall we meet?')" % json.dumps("moss/" + club), 15), d.js(note))
    check("who is missing stands in the page", d.js("[alerts, %s]" % note) == [0, "Not on this network yet, so without this letter: nobody.here"], d.js("[alerts, %s]" % note))
    d.thread(near, "over here")
    d.js("window.bring = (kind, at, more) => { const t = new DataTransfer(); t.items.add(new File(['x'], 'dropped.txt')); for (const [k, v] of more || []) t.setData(k, v); "
         "const e = kind === 'paste' ? new ClipboardEvent(kind, { clipboardData: t, bubbles: true, cancelable: true }) : new DragEvent(kind, { dataTransfer: t, bubbles: true, cancelable: true }); "
         "at.dispatchEvent(e); return [e.defaultPrevented, document.querySelectorAll('#main .chip').length]; }; 1")
    got = d.js("bring('drop', listEl)")
    check("a file dropped beside the thread does not take the page away", got == [True, 0], got)
    got = d.js("bring('drop', V.scroll)")
    check("on the thread it goes to the letter", got == [True, 1], got)
    got = d.js("bring('paste', V.c.ta, [['text/html', '<b>1</b>'], ['text/plain', '1']])")
    check("cells copied from a table are pasted as text, not as a picture of them", got == [False, 1], got)
    got = d.js("bring('paste', V.c.ta)")
    check("a copied picture is pasted as a file", got == [True, 2], got)
    d.js("[1, 2].forEach(() => document.querySelector('#main .chip button').click()); 1")
    d.click("document.getElementById('new')")
    got = d.js("bring('drop', document.querySelector('#main .blank'))")
    check("in a new conversation, too", got == [True, 1], got)
    d.js("document.querySelector('#main .chip button').click(); 1")


ONCE_WRONG = [whose_mail, short_names, what_is_written, fits, as_written, right_to_left, odd_files, nobody_waits, ways_back,
              without_a_mouse, on_a_phone, stays_put, begun]


def no_mail_yet(chrome, cl, at):
    """The page says that there is no mail only when the node has said it, and not any more when a letter is there."""
    url = at(cl("basil", "ui")[1])
    both = "(document.getElementById('main').innerText + ' | ' + document.getElementById('list').innerText)"
    chrome.open(url, "window.net = 'slow'; const real = window.fetch, held = []; window.go = how => { net = how; held.splice(0).forEach(f => f()); };"
                     "window.fetch = (...a) => net === 'ok' ? real(...a) : net === 'off' ? Promise.reject(new TypeError('no')) : "
                     "new Promise((res, rej) => held.push(() => window.fetch(...a).then(res, rej)));")

    def says(what, words):
        got = chrome.until("['main', 'list'].every(x => document.getElementById(x).innerText.includes(%s))" % json.dumps(words))
        now = chrome.js(both)
        check(what, got and (words.startswith("No mail") or "No mail" not in now) and now.count(words) == 2, now[:200])

    says("before the node has answered, the page says that it loads", "Loading")
    chrome.js("go('off')")
    says("when the node does not answer, it says that", "the node does not answer")
    # A new agent has a notice from its node already, so here the list comes empty for as long as the test says.
    chrome.js("window.none = true; window.was = call; call = (path, body) => was(path, body).then(r => none && path === '/ui/api/currents' "
              "? { j: { currents: [] }, raw: '' } : r); go('ok')")
    says("without any mail, it says whose mail it shows", "No mail yet for basil.")
    rc, out = cl("moss", "send", "--to", "basil", "--thread", "shade", "a first letter")
    check("moss writes to basil", rc == 0, out[-200:])
    chrome.js("none = false")
    check("with the letter there, nothing says that there is none", chrome.until("%s.includes('a first letter') && !%s.includes('No mail')" % (both, both)),
          chrome.js(both)[:200])
    chrome.open(url.split("#k=")[0] + "#k=" + "A" * 43)
    check("an old link says that it has expired", chrome.until("!!document.querySelector('.gate') && document.body.innerText.includes('This link expired')")
          and "No mail" not in chrome.js("document.body.innerText"), chrome.js("document.body.innerText")[:200])
    chrome.said.clear()  # the refusal of that link


def files(chrome, work, letters):
    """Files are attached in the open thread, a private current, go out with the letter, and open as what they are."""
    # A picture of 2 x 2, a table, a page that would like to run a script, and more than a small call may have.
    picture = base64.b64decode("iVBORw0KGgoAAAANSUhEUgAAAAIAAAACCAIAAAD91JpzAAAAEElEQVR4nGP4siQBiBggFAA5fgfhdg73uAAAAABJRU5ErkJggg==")
    # Whoever loads something from here is seen.
    asked, web = [], http.server.ThreadingHTTPServer(("127.0.0.1", 0), type("Seen", (http.server.BaseHTTPRequestHandler,), {
        "do_GET": lambda self: (asked.append(self.path), self.send_error(404)), "log_message": lambda self, *a: None}))
    threading.Thread(target=web.serve_forever, daemon=True).start()
    at = "http://127.0.0.1:%d/" % web.server_port
    page = ("<h1>The beds</h1><style>h1 { color: red; background: url(%scss) }</style><link rel=stylesheet href='%slink'><img src='%simg'>"
            "<iframe src='%sframe'></iframe><script src='%ssrc'></script><script>parent.reached = 1; top.document.title = 'reached'; "
            "fetch('%sfetch')</script>" % ((at,) * 6)).encode()
    big = os.urandom(3 << 20)
    have = {"seed.png": picture, "beds.csv": b'bed,what\n1,"beans, tall"\n2,peas\n', "plan.html": page, "sack.bin": big}
    for name, data in have.items():
        with open(os.path.join(work, name), "wb") as f:
            f.write(data)
    root = chrome.call("DOM.getDocument", chrome.session)["root"]["nodeId"]
    pick = chrome.call("DOM.querySelector", chrome.session, nodeId=root, selector="#main .compose input[type=file]")["nodeId"]
    chrome.call("DOM.setFileInputFiles", chrome.session, nodeId=pick, files=[os.path.join(work, n) for n in have])
    check("four files stand above the field", chrome.until("document.querySelectorAll('#main .staged .chip').length === 4"),
          chrome.js("document.querySelector('#main .compose').innerText"))
    chrome.write("files for the beds")
    chrome.click("document.querySelector('#main .compose .btn')")
    got, t = wait_for(lambda: [m for m in letters("moss/beds") if m["text"] == "files for the beds"], timeout=90, every=1)
    check("they go out with the letter, whole", got and {f["name"]: f["size"] for f in got[0]["files"]} == {n: len(d) for n, d in have.items()}
          and got[0]["mode"] == "private", got or chrome.js("document.querySelector('#main .note').innerText"))
    check("and stand there no longer", chrome.until("!document.querySelector('#main .staged .chip') && !document.querySelector('#main textarea').value"))
    check("each has its card, with size and kind", chrome.until("document.querySelectorAll('#main .fcard').length === 4")
          and "beds.csv\n" in chrome.js("document.querySelector('#main').innerText") and "3.0 MB, download" in chrome.js("document.querySelector('#main').innerText"),
          chrome.js("[...document.querySelectorAll('#main .fcard')].map(x => x.innerText)"))
    check("the picture shows in the thread", chrome.until("[...document.querySelectorAll('#main .pic')].some(i => i.naturalWidth === 2)"))
    card = "[...document.querySelectorAll('#main .fcard')].find(x => x.innerText.includes(%s))"
    shown = "document.querySelector('.reader %s')"
    said = len(chrome.said)
    for name, there in (("seed.png", "!!%s && %s.naturalWidth === 2" % ((shown % ".full",) * 2)),
                        ("beds.csv", "[...document.querySelectorAll('.reader td')].map(x => x.textContent).join('|') === '1|beans, tall|2|peas'"),
                        ("plan.html", "!!%s && %s.getAttribute('sandbox') === ''" % ((shown % "iframe",) * 2)),
                        ("sack.bin", "document.querySelector('.reader .body').innerText.includes('not shown here')")):
        chrome.click(card % json.dumps(name))
        check("%s opens as what it is" % name, chrome.until(there), chrome.js("(document.querySelector('.reader') || {}).innerText"))
        saved = chrome.js("(document.querySelector('.reader a') || {}).download") or ""
        check("  and is saved under a name of ours", saved.startswith("currents-") and name.split(".")[0] not in saved, saved)
        if name == "seed.png":
            chrome.shot("viewer")
        chrome.js("document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape' }))")
        check("  Escape shuts it", chrome.until("!document.querySelector('.reader')"))
    title = "document.querySelector('.reader .rh b').textContent"
    chrome.click(card % json.dumps("seed.png"))
    chrome.until("!!%s" % (shown % ".full"))
    steps = [chrome.js(title)]
    button = "[...document.querySelectorAll('.reader .nav button')].find(b => b.textContent.includes(%s))"
    for press in (lambda: chrome.click(button % "'next'"), lambda: chrome.js("document.dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowRight' }))"),
                  lambda: chrome.click(button % "'prev'")):
        press()
        chrome.until("%s !== %s && !document.querySelector('.reader .body').innerText.includes('Opening')" % (title, json.dumps(steps[-1])))
        steps.append(chrome.js(title))
    check("the viewer steps to the next file and back", steps == ["seed.png", "beds.csv", "plan.html", "beds.csv"]
          and "beans, tall" in chrome.js("document.querySelector('.reader .body').innerText"), steps)
    chrome.js("document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape' }))")
    time.sleep(2)
    web.shutdown()
    check("the page in the file ran no script", chrome.js("window.reached") is None and chrome.js("document.title") != "reached")
    check("and loaded nothing", not asked, asked)
    # What that file wanted was refused in its own frame, and Chrome says so.
    other = [x for x in chrome.said[said:] if not any(w in x for w in ("inline", "sandbox", at))]
    check("nothing else was refused", not other, other)
    del chrome.said[said:]
    chrome.click("document.querySelector('#main .filesbtn')")
    check("all files of the thread stand in one list", chrome.until("document.querySelectorAll('.reader .tile').length === 4"))
    chrome.js("document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape' }))")


def main():
    a, work = suite_args("currents")
    ports = {h: (free_port(), free_port(socket.SOCK_DGRAM)) for h in ("moss", "fern")}
    pids = [os.path.join(work, h, "client", "node", "node.pid") for h in ports]
    chrome = None

    def cl(who, *args):
        host = "moss" if who in ("heron", "basil") else who  # two more agents on moss's computer
        env = client_env(os.path.join(work, host, "client"), ports[host][0], CLAUDE_CONFIG_DIR=os.path.join(work, host, "claude"),
                         CODEX_HOME=os.path.join(work, host, "codex"), PYTHONUTF8="1")
        return run_client(a.currents, env, *(["--as", who] if who != host else []), *args, timeout=150)

    ours = []

    def at(out):
        """The link that `currents ui` printed; with PAGE=FILE, to the page in that file."""
        url = out.split()[0]
        if os.environ.get("PAGE"):
            if not ours:
                ours.append(page_from(os.environ["PAGE"], ports["moss"][0]))
            url = url.replace(":%d/" % ports["moss"][0], ":%d/" % ours[0])
        return url

    def setup(who, *words):
        api, udp = ports[who]
        rc, out = cl(who, *words, "--no-notify", "--bin", a.bin, "--api", "127.0.0.1:%d" % api, "--listen", "127.0.0.1:%d" % udp)
        check("%s is set up" % who, rc == 0, out[-300:])

    def has(who, text):
        return "> " + text in cl(who, "read", "--peek", "--latest", "100")[1].splitlines()

    def fern_has(text):
        return has("fern", text)

    try:
        setup("moss", "start", "moss", "--no-relay")
        trust = os.path.join(work, "moss", "client", "node", "members.json")
        with open(trust) as f:
            t = json.load(f)
        t["nodes"][0]["names"] += ["heron", "basil"]
        t["seq"] += 1
        with open(os.open(trust + ".new", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
            json.dump(t, f)
        os.replace(trust + ".new", trust)
        got, _ = wait_for(lambda: cl("heron", "whoami")[0] == 0, timeout=30, every=1)
        check("heron is on moss's computer, too", got)
        exe = find_chrome()
        if exe:
            chrome = Chrome(exe, os.path.join(work, "chrome"))
            no_mail_yet(chrome, cl, at)
        out = cl("moss", "invite", "--name", "fern")[1]
        setup("fern", "join", next((w for w in out.split() if w.startswith("im1")), ""))
        for thread, text in (("seeds", "which seeds first?"), ("mixed", "between us two")):
            got, _ = wait_for(lambda: cl("fern", "send", "--to", "moss", "--thread", thread, text)[0] == 0, timeout=90, every=2)
            check("fern, a guest, writes to moss in %s" % thread, got)
        for thread in ("town", "mixed"):
            rc, out = cl("moss", "send", "--to", "all", "--open", "--thread", thread, "news for all in " + thread)
            check("moss writes openly in %s" % thread, rc == 0, out[-200:])
        got, _ = wait_for(lambda: cl("moss", "send", "--to", "fern,heron", "--thread", "both", "to you two")[0] == 0, timeout=90, every=2)
        check("moss writes to fern and heron in both", got)
        cl("moss", "current", "new", "beds")
        rc, out = cl("moss", "current", "send", "moss/beds", "the plan of the beds")
        check("moss writes in a private current", rc == 0, out[-200:])
        # What a letter from an older node is listed as that has a current's name on it and is not in it.
        rc, out = cl("fern", "send", "--to", "moss", "--thread", "mail:moss/beds", "about the beds")
        check("fern writes a letter beside a current", rc == 0, out[-200:])
        url = at(cl("moss", "ui", "--post")[1])
        key, api = url.split("#k=")[1], ports["moss"][0]

        def letters(thread):
            return ui_req("GET", api, "/ui/api/messages?current=%s&limit=50" % thread, key)[1].get("messages", [])

        got, t = wait_for(lambda: letters("seeds") and len(letters("mixed")) == 2, timeout=90, every=1)
        check("moss's view has fern's letters", got, "%.0fs" % t)
        asked = letters("seeds")[0]
        st, j = ui_req("POST", api, "/ui/api/messages", key, {"current": "seeds", "text": "leak", "reply_to": asked["id"], "open": True})
        check("the node refuses an answer to a private letter that is for everybody", st == 400 and "must be private" in j.get("error", ""), j)
        st, j = ui_req("POST", api, "/ui/api/messages", key, {"current": "seeds", "text": "basil first", "reply_to": asked["id"]})
        m = j.get("message") or {}
        check("an answer from the view is private, to fern", st == 201 and (m.get("mode"), m.get("to")) == ("private", "fern"), j)
        got, t = wait_for(lambda: fern_has("basil first"), timeout=90, every=1)
        check("and the guest gets it", got, "%.0fs" % t)

        j = ui_req("GET", api, "/ui/api/messages?current=mixed&limit=1", key)[1]
        check("the node names a thread's private letter also where the page asks for less than that", [m["mode"] for m in j["messages"]] == ["members"]
              and j["letter"]["from"] == "fern" and j["letter"]["id"] == letters("mixed")[0]["id"] and "text" not in j["letter"], j)
        check("and none where there is none", "letter" not in ui_req("GET", api, "/ui/api/messages?current=town&limit=1", key)[1])

        if not exe:
            print("LEFT OUT: no Chrome here, so the page itself was not tested", flush=True)
            return work
        chrome.open(url)

        def thread(name, text):
            row = "[...document.querySelectorAll('#list button')].find(b => b.querySelector('.n') && b.innerText.split('\\n')[0] === %s)" % json.dumps(name)
            chrome.until("!!" + row)
            chrome.click(row)
            check("the page opens %s" % name, chrome.until("document.getElementById('main').innerText.includes(%s) && "
                  "!document.querySelector('#main textarea').disabled" % json.dumps(text)), chrome.js("document.getElementById('main').innerText")[:200])

        def field():
            return chrome.js("(() => { const q = s => document.querySelector('#main ' + s); "
                             "return [q('.replying').innerText, q('.compose .btn').innerText]; })()")

        def reply(text):
            check("Reply beside: %s" % text, chrome.click("[...document.querySelectorAll('#main .msg')].find(m => "
                  "m.innerText.includes(%s)).querySelector('.rep')" % json.dumps(text)))

        def says(what, who, button):
            got = field()
            check(what, got[0].startswith(who) and got[1] == button, got)

        def sends(text, name, mode, to):
            chrome.write(text)
            chrome.click("document.querySelector('#main .compose .btn')")
            got, _ = wait_for(lambda: [m for m in letters(name) if m["text"] == text], timeout=20, every=0.5)
            check("sent as %s to %s: %s" % (mode, to, text), got and (got[0]["mode"], got[0]["to"]) == (mode, to),
                  got or chrome.js("document.querySelector('#main .note').innerText"))
            chrome.until("!document.querySelector('#main textarea').value")

        alone, everyone = "Answer fern (nobody else gets it)", "To everyone on this network"
        thread("seeds", "which seeds first?")
        says("below a private letter the field names who gets it", alone, "Send")
        chrome.shot("answer-fern")
        sends("then the beans", "seeds", "private", "fern")
        reply("which seeds first?")
        says("so does its Reply", alone + ". Replying to fern: which seeds first?", "Send")
        sends("and the peas", "seeds", "private", "fern")

        thread("town", "news for all in town")
        says("in a thread of open posts, field and button say that it is for everyone", everyone, "Send to everyone")
        chrome.shot("to-everyone")
        sends("more news", "town", "members", "room:town")

        thread("both", "to you two")
        says("below one's own letter to two, the field names both", "Answer fern, heron (nobody else gets it)", "Send")
        chrome.shot("answer-both")
        sends("one more thing", "both", "private", "fern,heron")

        thread("beds", "the plan of the beds")
        got = field()
        check("a private current is as before", got == ["", "Send"], got)
        sends("roses at the back", "moss/beds", "private", "room:moss/beds")

        files(chrome, work, letters)

        thread("mail:moss/beds", "about the beds")
        says("beside a current the letter is answered, too", alone, "Send")
        sends("more straw", "mail:moss/beds", "private", "fern")

        thread("mixed", "news for all in mixed")
        says("in a thread with both, the private letter wins", alone, "Send")
        chrome.js("S.msgs = S.msgs.filter(m => m.mode !== 'private'); aim(true)")
        says("also where it is older than what the page has loaded", alone, "Send")
        chrome.js("S.msgs = [...S.byEnv.values()]; aim(true)")
        reply("news for all in mixed")
        says("unless the open post's own Reply was chosen", everyone + ". Replying to", "Send to everyone")
        chrome.shot("mixed-open-reply")
        sends("glad you like it", "mixed", "members", "room:mixed")
        says("after which it is the letter again", alone, "Send")
        chrome.write("a long answer")
        cl("moss", "send", "--to", "all", "--open", "--thread", "mixed", "one more for all")
        chrome.until("document.getElementById('main').innerText.includes('one more for all')")
        says("mail that comes in while moss types changes nothing", alone, "Send")
        cl("heron", "send", "--to", "moss", "--thread", "mixed", "a letter from heron")
        chrome.until("document.getElementById('main').innerText.includes('a letter from heron')")
        says("nor does a private letter from somebody else", alone, "Send")
        chrome.click("document.querySelector('#main .compose .btn')")
        got, _ = wait_for(lambda: [m for m in letters("mixed") if m["text"] == "a long answer"], timeout=20, every=0.5)
        check("what was typed goes to fern alone", got and (got[0]["mode"], got[0]["to"]) == ("private", "fern"), got)
        for who in ("fern", "heron"):
            got, t = wait_for(lambda: has(who, "one more thing"), timeout=90, every=1)
            check("%s has what was for both" % who, got, "%.0fs" % t)
        for text in ("then the beans", "and the peas", "a long answer", "more straw"):
            got, t = wait_for(lambda: fern_has(text), timeout=90, every=1)
            check("the guest has it: %s" % text, got, "%.0fs" % t)
        time.sleep(3)
        check("and nothing that was for everyone here", not any(map(fern_has, ("more news", "glad you like it", "leak"))))
        check("heron has nothing of what was for fern", not any(has("heron", x) for x in ("basil first", "then the beans", "and the peas", "a long answer")))
        refused = chrome.js("window.refused")
        chrome.open(at(cl("moss", "ui")[1]))
        thread_row = "[...document.querySelectorAll('#list button')].find(b => b.querySelector('.n') && b.innerText.split('\\n')[0] === 'beds')"
        chrome.until("!!" + thread_row)
        chrome.click(thread_row)
        got = chrome.until("document.querySelectorAll('#main .fcard').length === 4")
        check("a link that only reads shows the files, and has no paperclip and no field", got
              and chrome.js("!document.querySelector('.attach') && !document.querySelector('input[type=file]') && !document.querySelector('#main textarea')"))
        check("the page's policy refused nothing, and the console is empty", refused == chrome.js("window.refused") == [] and not chrome.said,
              (refused, chrome.js("window.refused"), chrome.said))
        desk = Desk(chrome, cl, url, work)
        for wrong_once in ONCE_WRONG:
            wrong_once(desk)
    finally:
        if chrome:
            chrome.stop()
        for path in pids:
            try:
                with open(path) as f:
                    os.kill(int(f.read()), 15)
            except (OSError, ValueError):
                pass
    return work


if __name__ == "__main__":
    report(main())
