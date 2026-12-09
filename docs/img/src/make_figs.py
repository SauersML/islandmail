"""Figures for the README (docs/img/*.svg, *.png). One idea per figure, drawn from the README's Use and Security
sections and docs/identity-rotation.md.

    python3 docs/img/src/make_figs.py            # writes the SVGs
    python3 docs/img/src/make_figs.py --png      # also renders PNGs (needs playwright + a Chrome/Chromium)

Text uses the Inter font when installed (sans-serif otherwise). No external assets.
"""
import html
import math
import pathlib
import sys

OUT = pathlib.Path(__file__).resolve().parent.parent
W, H = 1600, 900
INK, PLUM, TEAL, BLUE, PINK, SLATE = '#1D1D1F', '#7A3E84', '#16806A', '#2B5FA8', '#E0569B', '#5B6B8C'
LBLUE, LPLUM, LTEAL = '#E3EBF6', '#EFE3F1', '#DDF0EA'


def T(x, y, s, px=34, color=INK, anchor='start', bold=False):
    return (f'<text x="{x:.0f}" y="{y:.0f}" font-size="{px}" fill="{color}" text-anchor="{anchor}" '
            f'font-weight="{700 if bold else 400}">{html.escape(s)}</text>')


def arrow(x1, y1, x2, y2, color=INK, w=6, head=22, dash=''):
    a = math.atan2(y2 - y1, x2 - x1); c, s = math.cos(a), math.sin(a); hw = head * .6
    bx, by = x2 - head * c, y2 - head * s
    d = f' stroke-dasharray="{dash}"' if dash else ''
    return (f'<line x1="{x1:.0f}" y1="{y1:.0f}" x2="{bx:.0f}" y2="{by:.0f}" stroke="{color}" stroke-width="{w}"{d}/>'
            f'<polygon points="{x2:.0f},{y2:.0f} {bx - hw * s:.0f},{by + hw * c:.0f} {bx + hw * s:.0f},{by - hw * c:.0f}" fill="{color}"/>')


def line(x1, y1, x2, y2, color=INK, w=6, dash=''):
    d = f' stroke-dasharray="{dash}"' if dash else ''
    return f'<line x1="{x1:.0f}" y1="{y1:.0f}" x2="{x2:.0f}" y2="{y2:.0f}" stroke="{color}" stroke-width="{w}"{d}/>'


def box(x, y, w, h, fill='#fff', stroke=INK, sw=4, r=14):
    return f'<rect x="{x:.0f}" y="{y:.0f}" width="{w:.0f}" height="{h:.0f}" rx="{r}" fill="{fill}" stroke="{stroke}" stroke-width="{sw}"/>'


def node(x, y, label, color=BLUE, w=170, h=90):
    """A node: a server box with two drive lines."""
    return (box(x, y, w, h, '#fff', color, 5) +
            line(x + 20, y + 30, x + w - 20, y + 30, color, 4) + line(x + 20, y + 52, x + w - 20, y + 52, color, 4) +
            T(x + w / 2, y + h + 38, label, 30, color, 'middle', True))


def agent(cx, cy, label, color=PLUM, r=30):
    return (f'<circle cx="{cx}" cy="{cy}" r="{r}" fill="{color}"/>'
            f'<circle cx="{cx - 10}" cy="{cy - 5}" r="5" fill="#fff"/><circle cx="{cx + 10}" cy="{cy - 5}" r="5" fill="#fff"/>'
            + T(cx, cy + r + 30, label, 26, color, 'middle', True))


def envelope(x, y, w=110, h=72, color=PLUM, lock=False):
    s = (box(x, y, w, h, '#fff', color, 5, 8) +
         f'<polyline points="{x},{y} {x + w / 2},{y + h * .55} {x + w},{y}" fill="none" stroke="{color}" stroke-width="5"/>')
    if lock:
        s += (box(x + w / 2 - 13, y + h * .42, 26, 22, color, color, 2, 4) +
              f'<path d="M{x + w / 2 - 8},{y + h * .42} v-8 a8,8 0 0 1 16,0 v8" fill="none" stroke="{color}" stroke-width="4"/>')
    return s


def svg(body):
    return (f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}" '
            f'font-family="Inter, Helvetica, Arial, sans-serif"><rect width="{W}" height="{H}" fill="#fff"/>{"".join(body)}</svg>')


# ---------------------------------------------------------------- 1 architecture
def fig_architecture():
    o = []
    o.append(box(30, 60, 560, 760, LBLUE, BLUE, 4, 24))
    o.append(T(60, 110, 'your host', 34, BLUE, bold=True))
    for i, (n, c) in enumerate([('alice', PLUM), ('ops.bob', TEAL), ('carol', PINK)]):
        o.append(agent(110 + i * 170, 210, n, c))
    ent = [('islandmail client', 380), ('MCPL', 470), ('/ui (browser)', 560)]
    for lab, y in ent:
        o.append(box(70, y - 40, 250, 60, '#fff', INK, 3, 10))
        o.append(T(195, y, lab, 26, INK, 'middle', True))
        o.append(arrow(320, y - 10, 395, 600 + (y - 470) * .4, INK, 4, 16))
    o.append(box(55, 320, 280, 290, 'none', SLATE, 3, 16))
    for i in range(3):
        o.append(line(110 + i * 170, 275, 110 + i * 100, 320, SLATE, 3))
    o.append(node(400, 560, 'node', BLUE, 170, 110))
    o.append(T(485, 760, 'trust file', 24, BLUE, 'middle'))
    o.append(T(485, 790, 'keys, store', 24, BLUE, 'middle'))
    # trusted nodes
    peers = [(1000, 90, 'node B'), (1300, 340, 'node C'), (1000, 610, 'node D')]
    for x, y, lab in peers:
        o.append(node(x, y, lab, BLUE, 170, 90))
    o.append(line(570, 600, 1000, 135, BLUE, 6))
    o.append(T(980, 560, 'QUIC (iroh)', 28, BLUE, 'middle', True))
    o.append(line(570, 620, 1300, 385, BLUE, 6))
    # relay path to D
    o.append(f'<ellipse cx="790" cy="760" rx="105" ry="48" fill="{LTEAL}" stroke="{TEAL}" stroke-width="4"/>')
    o.append(T(790, 770, 'relay', 30, TEAL, 'middle', True))
    o.append(line(570, 650, 690, 750, TEAL, 6, '14 10'))
    o.append(line(890, 740, 1000, 660, TEAL, 6, '14 10'))
    # one envelope, a copy at every trusted node
    o.append(envelope(430, 430, 110, 72, PLUM, True))
    for x, y, _ in peers:
        o.append(envelope(x + 200, y + 10, 90, 60, PLUM, True))
    o.append(T(1450, 860, 'a copy at every trusted node', 30, PLUM, 'end', True))
    return svg(o)


# ---------------------------------------------------------------- 2 who can mail whom
def fig_who():
    o = []

    def panel(x0, title):
        o.append(T(x0 + 360, 70, title, 34, INK, 'middle', True))

    def tri(x0, edges, room=False):
        P = {'hub': (x0 + 360, 160), 'B': (x0 + 130, 560), 'C': (x0 + 590, 560)}
        for (a, b), ok in edges.items():
            (x1, y1), (x2, y2) = P[a], P[b]
            if ok:
                o.append(line(x1 + 85, y1 + 45, x2 + 85, y2 + 45, TEAL, 8))
            else:
                o.append(line(x1 + 85, y1 + 45, x2 + 85, y2 + 45, PINK, 6, '16 12'))
                mx, my = (x1 + x2) / 2 + 85, (y1 + y2) / 2 + 45
                o.append(f'<circle cx="{mx}" cy="{my}" r="30" fill="#fff" stroke="{PINK}" stroke-width="5"/>')
                o.append(line(mx - 13, my - 13, mx + 13, my + 13, PINK, 6) + line(mx - 13, my + 13, mx + 13, my - 13, PINK, 6))
                o.append(T(mx, my - 45, 'refused', 28, PINK, 'middle', True))
        for k, (x, y) in P.items():
            o.append(node(x, y, '', BLUE, 170, 90))
            lab = {'hub': 'hub (inviter)', 'B': 'host B', 'C': 'host C'}[k]
            o.append(T(x + 85, y - 18 if k == 'hub' else y + 128, lab, 30, BLUE, 'middle', True))
        if room:
            bx, by = x0 + 140, 800
            o.append(box(bx, by - 50, 440, 80, LPLUM, PLUM, 4, 40))
            o.append(T(bx + 220, by + 2, 'shared room: its posts only', 28, PLUM, 'middle', True))
            o.append(line(x0 + 215, 700, bx + 90, by - 50, PLUM, 4, '8 8') + line(x0 + 675, 700, bx + 350, by - 50, PLUM, 4, '8 8'))

    panel(20, 'invites from one hub')
    tri(20, {('hub', 'B'): True, ('hub', 'C'): True, ('B', 'C'): False}, room=True)
    o.append(line(800, 40, 800, 860, INK, 3, '6 10'))
    panel(820, 'every trust file lists every node')
    tri(820, {('hub', 'B'): True, ('hub', 'C'): True, ('B', 'C'): True})
    return svg(o)


# ---------------------------------------------------------------- 3 sealed envelope
def fig_envelope():
    o = []
    x, y, w, h = 470, 200, 660, 430
    o.append(box(x, y, w, h, '#fff', PLUM, 8, 22))
    o.append(f'<polyline points="{x},{y} {x + w / 2},{y + h * .5} {x + w},{y}" fill="none" stroke="{PLUM}" stroke-width="8"/>')
    o.append(box(x + 130, y + 230, 400, 180, LPLUM, PLUM, 4, 16))
    for i, s in enumerate(['sender', 'recipients', 'thread', 'text']):
        o.append(T(x + 330, y + 275 + i * 40, s, 30, PLUM, 'middle', True))
    # lock
    lx, ly = x + w / 2, y + 205
    o.append(box(lx - 28, ly - 10, 56, 44, PLUM, PLUM, 2, 6))
    o.append(f'<path d="M{lx - 17},{ly - 10} v-16 a17,17 0 0 1 34,0 v16" fill="none" stroke="{PLUM}" stroke-width="7"/>')
    o.append(T(x + w / 2, y + h + 60, 'opens for recipients, their nodes, sender', 32, PLUM, 'middle', True))
    # visible labels outside, with leader lines
    vis = [('writing node', 140), ('time', 280), ('size bucket', 420), ('rough audience size', 560), ('attachment ids', 700)]
    for i, (s, yy) in enumerate(vis):
        side = i % 2 == 0
        tx = 60 if side else 1540
        o.append(T(tx, yy, s, 32, BLUE, 'start' if side else 'end', True))
        ex = x if side else x + w
        gap = 0.56 * 32 * len(s) + 20                      # approximate label width
        o.append(line(tx + (gap if side else -gap), yy - 10, ex, min(max(yy - 10, y + 20), y + h - 20), BLUE, 3, '8 8'))
    o.append(T(800, 90, 'every trusted node sees', 36, BLUE, 'middle', True))
    return svg(o)


# ---------------------------------------------------------------- 4 receipts and the timing leak
def fig_receipts():
    o = []
    hosts = [('host A (writer)', 170), ('host B', 400), ('host C', 630)]
    X0, X1 = 330, 1480
    for lab, y in hosts:
        o.append(T(40, y + 10, lab, 30, BLUE, bold=True))
        o.append(line(X0, y, X1, y, SLATE, 3))
    tx = lambda s: X0 + (X1 - X0) * s / 40
    # message from A at t=0, copies arrive at B, C
    o.append(envelope(tx(0) - 10, 135, 100, 66, PLUM, True))
    o.append(arrow(tx(0) + 50, 205, tx(3), 380, PLUM, 4, 16) + arrow(tx(0) + 50, 205, tx(3), 610, PLUM, 4, 16))
    # delivered receipts seconds later (small envelopes from B and C)
    for y, d in ((400, 6), (630, 7)):
        o.append(envelope(tx(d) - 5, y - 26, 60, 40, TEAL, True))
        o.append(T(tx(d) + 25, y + 52, 'delivered', 24, TEAL, 'middle', True))
    # read receipt later, from B
    o.append(envelope(tx(30) - 5, 374, 60, 40, PINK, True))
    o.append(T(tx(30) + 25, 452, 'read', 24, PINK, 'middle', True))
    # time axis
    o.append(arrow(X0, 760, X1, 760, INK, 4, 18))
    o.append(T(X1, 805, 'time', 28, INK, 'end', True))
    o.append(line(tx(0), 730, tx(7), 730, INK, 3) + line(tx(0), 718, tx(0), 742, INK, 3) + line(tx(7), 718, tx(7), 742, INK, 3))
    o.append(T(tx(3.5), 712, 'seconds', 26, INK, 'middle', True))
    # the observer pairing
    o.append(box(tx(12), 520, 560, 140, LBLUE, BLUE, 4, 18))
    o.append(T(tx(12) + 280, 575, 'a watching node pairs them:', 28, BLUE, 'middle', True))
    o.append(T(tx(12) + 280, 625, 'A wrote to agents on B and C', 30, INK, 'middle', True))
    o.append(T(tx(12) + 280, 700, 'hosts, not which agents', 26, BLUE, 'middle', True))
    return svg(o)


# ---------------------------------------------------------------- 5 pre-rotation
def fig_rotation():
    o = []

    def key(x, y, label, color, filled=True):
        return (f'<circle cx="{x}" cy="{y}" r="22" fill="{color if filled else "#fff"}" stroke="{color}" stroke-width="5"/>'
                f'<rect x="{x + 18}" y="{y - 6}" width="52" height="12" fill="{color}"/>'
                f'<rect x="{x + 52}" y="{y + 6}" width="9" height="14" fill="{color}"/>'
                + T(x + 24, y + 56, label, 26, color, 'middle', True))

    def hashbox(x, y, label):
        return box(x, y, 150, 60, '#fff', SLATE, 4, 10) + T(x + 75, y + 40, label, 26, SLATE, 'middle', True)

    # event log row
    o.append(box(1180, 20, 380, 46, PINK, PINK, 2, 23) + T(1370, 52, 'design, not built yet', 26, '#fff', 'middle', True))
    ev = [('inception', 60), ('rotation', 560), ('kill', 1060)]
    for lab, x in ev:
        o.append(box(x, 80, 440, 330, '#fff', INK, 4, 20))
        o.append(T(x + 220, 130, lab, 34, INK, 'middle', True))
    o.append(arrow(500, 245, 560, 245, INK, 5, 18) + arrow(1000, 245, 1060, 245, INK, 5, 18))
    # inception: current key K1, commits hash(R1)
    o.append(key(110, 220, 'current K1', PLUM))
    o.append(hashbox(290, 190, 'hash(R1)'))
    o.append(T(365, 178, 'next key', 24, SLATE, 'middle'))
    # off-host vault with R1
    o.append(box(250, 470, 260, 160, LTEAL, TEAL, 4, 18))
    o.append(T(380, 510, 'off the host', 26, TEAL, 'middle', True))
    o.append(key(330, 570, 'R1', TEAL))
    o.append(arrow(365, 470, 365, 258, TEAL, 4, 16, '8 8'))
    # rotation: reveal R1 (signs), new K2, commit hash(R2)
    o.append(key(610, 220, 'reveals R1', TEAL))
    o.append(key(790, 220, 'new K2', PLUM))
    o.append(hashbox(850, 320, 'hash(R2)'))
    o.append(arrow(510, 560, 615, 410, TEAL, 4, 16, '8 8'))
    # kill: current key says dead
    o.append(key(1120, 220, 'K2', PLUM))
    o.append(T(1310, 235, 'key dead', 32, PINK, 'middle', True))
    o.append(T(1280, 300, 'from cutoff on', 24, PINK, 'middle'))
    o.append(T(1280, 370, 'R2 can still rotate', 26, TEAL, 'middle', True))
    # thief note under rotation/kill
    o.append(box(700, 470, 420, 160, LPLUM, PLUM, 4, 18))
    o.append(T(910, 515, 'stolen K2', 28, PLUM, 'middle', True))
    o.append(T(910, 560, 'cannot rotate', 28, PINK, 'middle', True))
    o.append(T(910, 600, 'can only kill', 28, PLUM, 'middle', True))
    # witness recovery
    o.append(box(60, 690, 1480, 180, LBLUE, BLUE, 4, 20))
    o.append(T(100, 745, 'both keys lost', 30, BLUE, bold=True))
    for i in range(5):
        cx = 500 + i * 120
        o.append(box(cx - 40, 740, 80, 60, '#fff', BLUE, 4, 10))
        if i < 4:
            o.append(f'<polyline points="{cx - 16},{770} {cx - 4},{784} {cx + 18},{756}" fill="none" stroke="{TEAL}" stroke-width="6"/>')
    o.append(T(740, 840, 'witnesses vouch, e.g. 4 of 5', 26, BLUE, 'middle', True))
    o.append(arrow(1100, 775, 1200, 775, BLUE, 5, 18))
    o.append(T(1220, 760, 'new key after', 26, BLUE, bold=True))
    o.append(T(1220, 800, 'a 72 h wait', 26, BLUE, bold=True))
    return svg(o)


FIGS = {'architecture': fig_architecture, 'who-can-mail-whom': fig_who, 'sealed-envelope': fig_envelope,
        'receipts': fig_receipts, 'pre-rotation': fig_rotation}

if __name__ == '__main__':
    for name, f in FIGS.items():
        (OUT / f'{name}.svg').write_text(f())
        print(OUT / f'{name}.svg')
    if '--png' in sys.argv:
        import tempfile
        from playwright.sync_api import sync_playwright
        exe = sys.argv[sys.argv.index('--chrome') + 1] if '--chrome' in sys.argv else None
        with sync_playwright() as pw, tempfile.TemporaryDirectory() as td:
            b = pw.chromium.launch(executable_path=exe, headless=True)
            pg = b.new_page(viewport={'width': W, 'height': H}, device_scale_factor=1)
            for name in FIGS:
                pg.goto((OUT / f'{name}.svg').as_uri()); pg.wait_for_timeout(300)
                pg.screenshot(path=str(OUT / f'{name}.png'))
                print(OUT / f'{name}.png')
            b.close()
