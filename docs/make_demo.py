#!/usr/bin/env python3
"""Generate docs/demo.gif: a fake terminal drawn with Pillow from REAL
SMBOING output recorded in docs/demo_scan.ansi and docs/demo_browse.ansi
(no screen capture, no metadata in the GIF). Target is a local-only
(127.0.0.1) throwaway SMB share with fully fictitious files, set up and
torn down by ../smboing-demo.sh — never a real external host.

Re-record the outputs: run `sudo bash smboing-demo.sh` (see that script
for the exact setup/teardown it performs), which writes demo_scan.ansi
and demo_browse.ansi into this docs/ folder.

Usage: python3 docs/make_demo.py   (needs Pillow)
"""
import re
from pathlib import Path
from PIL import Image, ImageDraw, ImageFont

HERE = Path(__file__).resolve().parent
FONT = ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf", 13)
CW, CH = 8, 17
COLS, ROWS = 125, 24
W, H = COLS * CW + 20, ROWS * CH + 44
BG, FG, BAR = (14, 20, 16), (205, 212, 205), (32, 40, 34)
LIGHT = (170, 230, 150)
ANSI = re.compile(r"\x1b\[([0-9;]*)m")
PROMPT = re.compile(r"(\x1b\[38;5;34m> \x1b\[0m)")


def xterm256(n):
    if n < 16:
        base = [(0, 0, 0), (205, 49, 49), (13, 188, 121), (229, 229, 16), (36, 114, 200),
                (188, 63, 188), (17, 168, 205), (229, 229, 229)]
        return base[n % 8]
    if n >= 232:
        v = 8 + (n - 232) * 10
        return (v, v, v)
    n -= 16
    lv = [0, 95, 135, 175, 215, 255]
    return (lv[n // 36], lv[(n // 6) % 6], lv[n % 6])


def parse(text):
    lines, cur, col, pos = [], [], FG, 0

    def put(chunk):
        nonlocal cur
        for ch in chunk:
            if ch == "\n":
                lines.append(cur)
                cur = []
            else:
                cur.append((ch, col))

    for m in ANSI.finditer(text):
        put(text[pos:m.start()])
        pos = m.end()
        p = m.group(1)
        if p in ("0", ""):
            col = FG
        elif p.startswith("38;5;"):
            col = xterm256(int(p.split(";")[2]))
    put(text[pos:])
    if cur:
        lines.append(cur)
    wrapped = []
    for ln in lines:
        if not ln:
            wrapped.append(ln)
            continue
        for i in range(0, len(ln), COLS):
            wrapped.append(ln[i:i + COLS])
    return wrapped


def render(lines, cursor=True):
    im = Image.new("RGB", (W, H), BG)
    d = ImageDraw.Draw(im)
    d.rectangle([0, 0, W, 24], fill=BAR)
    for i, c in enumerate([(200, 70, 60), (210, 180, 60), (107, 142, 35)]):
        d.ellipse([10 + i * 18, 7, 20 + i * 18, 17], fill=c)
    d.text((W // 2 - 60, 5), "smboing - demo", font=FONT, fill=(190, 205, 180))
    lines = lines[-ROWS:]
    for y, line in enumerate(lines):
        for x, (ch, col) in enumerate(line[:COLS]):
            d.text((10 + x * CW, 32 + y * CH), ch, font=FONT, fill=col)
    if cursor and lines:
        x0 = 10 + min(len(lines[-1]), COLS) * CW
        y0 = 32 + (len(lines) - 1) * CH
        d.rectangle([x0, y0, x0 + CW - 2, y0 + CH - 3], fill=(140, 200, 120))
    return im


frames, durs = [], []


def add(lines, ms, cursor=True):
    frames.append(render(lines, cursor))
    durs.append(ms)


def typed(lines, text, ms=140):
    for i in range(1, len(text) + 1):
        add(lines[:-1] + [lines[-1] + [(c, LIGHT) for c in text[:i]]], ms)
    lines[-1] = lines[-1] + [(c, LIGHT) for c in text]


# 1) smboingscan.py - detection only (no sudo needed)
screen = [[(c, (160, 185, 150)) for c in "$ python3 smboingscan.py 127.0.0.1 1445"], []]
add(screen, 900)
for ln in parse((HERE / "demo_scan.ansi").read_text()):
    screen.append(ln)
    add(screen, 160)
screen += [[], [(c, (130, 150, 125)) for c in "# local-only throwaway target (127.0.0.1), fictitious files"]]
add(screen, 2600)

# 2) smboing.py - list, mount, browse, retrieve (real output, keystrokes replayed)
screen = [[(c, (160, 185, 150)) for c in "$ sudo python3 smboing.py 127.0.0.1 1445"], []]
add(screen, 900)
raw = (HERE / "demo_browse.ansi").read_text()
parts = PROMPT.split(raw)  # [head, prompt1, content1, prompt2, content2, ...]
# prompts in order: share choice, browse menu (select folder), browse menu (copy)
keys = ["2", "c1", "s"]
head = parse(parts[0])
for ln in head:
    screen.append(ln)
    add(screen, 140)
k = 0
for i in range(1, len(parts), 2):
    screen.append(parse(parts[i])[0])  # the "> " prompt itself, as its own line
    add(screen, 300)
    if k < len(keys):
        typed(screen, keys[k])
        k += 1
    add(screen, 350, False)
    out = [l for l in parse(parts[i + 1]) if l] if i + 1 < len(parts) else []
    for ln in out:
        screen.append(ln)
        add(screen, 110, False)
    add(screen, 500, False)
    if i + 2 < len(parts):
        screen.append([])
screen += [[], [(c, (130, 150, 125)) for c in "# local-only throwaway target, torn down right after recording"]]
add(screen, 3200, False)

frames[0].save(HERE / "demo.gif", save_all=True, append_images=frames[1:], duration=durs,
               loop=0, optimize=True)
print(f"{len(frames)} frames -> docs/demo.gif")
