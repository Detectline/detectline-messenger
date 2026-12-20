"""Turns target/demo/frames.json from record.py into assets/demo.gif."""

import json, os, subprocess, pyte
from PIL import Image, ImageDraw, ImageFont

W, H = 90, 26
FONT = ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf", 14)
BOLD = ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf", 14)
EMOJI = ImageFont.truetype("/usr/share/fonts/truetype/noto/NotoColorEmoji.ttf", 109)
CW = round(FONT.getlength("M")); CH = 19
BG = (15, 15, 23); FG = (214, 214, 230)
NAMED = {"black": (30, 30, 40), "red": (248, 113, 113), "green": (74, 222, 128), "yellow": (250, 204, 21),
         "blue": (96, 165, 250), "magenta": (224, 128, 214), "cyan": (103, 232, 249), "white": (230, 230, 240),
         "brightblack": (128, 128, 150)}
OUTER = (205, 225, 250); PAD = 28; BAR = 30
emoji_cache = {}

def color(c, default):
    if c == "default": return default
    if c in NAMED: return NAMED[c]
    if len(c) == 6:
        try: return tuple(int(c[i:i+2], 16) for i in (0, 2, 4))
        except ValueError: pass
    return default

def is_emoji(ch):
    return any(ord(x) >= 0x1F000 for x in ch) or ch[:1] in "⏱❤"

def emoji(ch):
    if ch not in emoji_cache:
        im = Image.new("RGBA", (140, 140), (0, 0, 0, 0))
        ImageDraw.Draw(im).text((6, 6), ch, font=EMOJI, embedded_color=True)
        im = im.crop(im.getbbox() or (0, 0, 1, 1))
        s = CH - 3
        emoji_cache[ch] = im.resize((s, s), Image.LANCZOS)
    return emoji_cache[ch]

def pane(text):
    screen = pyte.Screen(W, H); stream = pyte.Stream(screen)
    stream.feed(text.rstrip("\n").replace("\n", "\r\n"))
    img = Image.new("RGB", (W * CW, H * CH), BG); d = ImageDraw.Draw(img)
    for y in range(H):
        row = screen.buffer[y]
        for x in range(W):
            c = row[x]
            fg, bg = color(c.fg, FG), color(c.bg, BG)
            if c.reverse: fg, bg = bg, fg
            if bg != BG: d.rectangle([x * CW, y * CH, (x + 1) * CW - 1, (y + 1) * CH - 1], fill=bg)
            ch = c.data
            if not ch or ch == " ": continue
            if is_emoji(ch):
                img.paste(emoji(ch), (x * CW, y * CH + 1), emoji(ch))
            elif ch in "─│╭╮╰╯":
                mx, my = x * CW + CW // 2, y * CH + CH // 2
                x0, x1, y0, y1 = x * CW, (x + 1) * CW, y * CH, (y + 1) * CH
                seg = {"─": [((x0, my), (x1, my))], "│": [((mx, y0), (mx, y1))],
                       "╭": [((mx, my), (x1, my)), ((mx, my), (mx, y1))], "╮": [((x0, my), (mx, my)), ((mx, my), (mx, y1))],
                       "╰": [((mx, y0), (mx, my)), ((mx, my), (x1, my))], "╯": [((mx, y0), (mx, my)), ((x0, my), (mx, my))]}[ch]
                for a, b in seg: d.line([a, b], fill=fg, width=1)
            else:
                d.text((x * CW, y * CH + 2), ch, font=BOLD if c.bold else FONT, fill=fg)
    return img

def window(img, title):
    w, h = img.size
    win = Image.new("RGB", (w + 16, h + BAR + 8), BG)
    d = ImageDraw.Draw(win)
    d.rectangle([0, 0, w + 16, BAR], fill=(26, 26, 38))
    for i, col in enumerate([(255, 95, 87), (254, 188, 46), (40, 200, 64)]):
        d.ellipse([12 + i * 20, 10, 24 + i * 20, 22], fill=col)
    d.text((80, 8), title, font=FONT, fill=(150, 150, 175))
    win.paste(img, (8, BAR + 2))
    return win

def rounded(base, im, pos, r=12):
    mask = Image.new("L", im.size, 0)
    ImageDraw.Draw(mask).rounded_rectangle([0, 0, im.size[0] - 1, im.size[1] - 1], r, fill=255)
    base.paste(im, pos, mask)

OUT = "target/demo"
frames = json.load(open(f"{OUT}/frames.json"))
os.makedirs(f"{OUT}/png", exist_ok=True)
for f in os.listdir(f"{OUT}/png"): os.remove(f"{OUT}/png/{f}")
lines = []
for i, (t, a, b) in enumerate(frames):
    wa, wb = window(pane(a), "alice — dlm"), window(pane(b), "bob — dlm")
    out = Image.new("RGB", (PAD * 3 + wa.width + wb.width, PAD * 2 + wa.height), OUTER)
    rounded(out, wa, (PAD, PAD)); rounded(out, wb, (PAD * 2 + wa.width, PAD))
    out.save(f"{OUT}/png/{i:04d}.png")
    nxt = frames[i + 1][0] if i + 1 < len(frames) else t + 3.0
    lines += [f"file 'png/{i:04d}.png'", f"duration {max(nxt - t, 0.04):.3f}"]
lines.append(f"file 'png/{len(frames) - 1:04d}.png'")
open(f"{OUT}/list.txt", "w").write("\n".join(lines) + "\n")
subprocess.run(["ffmpeg", "-loglevel", "error", "-y", "-f", "concat", "-safe", "0", "-i", f"{OUT}/list.txt",
                "-vf", "fps=12,split[a][b];[a]palettegen=max_colors=128:stats_mode=diff[p];"
                "[b][p]paletteuse=dither=none:diff_mode=rectangle", "assets/demo.gif"], check=True)
print("wrote assets/demo.gif")
