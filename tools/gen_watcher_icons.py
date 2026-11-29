#!/usr/bin/env python3
"""Generate the Meme Watcher menu-bar template icons (assets/*.png) and the app icon (assets/app-icon-1024.png).

Template icons are black on transparent (macOS tints them for light/dark menu bars); state is a glyph variant, not a colour:
following = eye with a ring pupil, synced = eye with a solid pupil, error = eye with a slash, update = eye with an up-arrow badge.
Needs Pillow. Output is committed, so this only runs when the design changes."""
import os
from PIL import Image, ImageDraw

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "assets")
S = 8  # supersample


def eye(d, n, w, pupil, slash=False):
    cx, cy = n * 0.5, n * 0.48
    hw, hh = n * 0.44, n * 0.27
    top = [(cx + hw * t, cy - hh * (1 - t * t) ** 0.9) for t in [i / 40 * 2 - 1 for i in range(41)]]
    bot = [(x, 2 * cy - y) for x, y in top]
    d.line(top, fill=255, width=w, joint="curve")
    d.line(bot, fill=255, width=w, joint="curve")
    r = n * 0.15
    if pupil == "ring":
        d.ellipse([cx - r, cy - r, cx + r, cy + r], outline=255, width=w)
    else:
        d.ellipse([cx - r, cy - r, cx + r, cy + r], fill=255)
    if slash:
        line = [(n * 0.14, n * 0.9), (n * 0.86, n * 0.1)]
        d.line(line, fill=0, width=w * 3)
        d.line(line, fill=255, width=w)


def badge_arrow(d, n, w):
    bx, by, br = n * 0.78, n * 0.76, n * 0.2
    d.ellipse([bx - br - w, by - br - w, bx + br + w, by + br + w], fill=0)
    d.ellipse([bx - br, by - br, bx + br, by + br], fill=255)
    a = br * 0.55
    d.polygon([(bx, by - a), (bx - a, by + a * 0.1), (bx + a, by + a * 0.1)], fill=0)
    d.rectangle([bx - a * 0.3, by, bx + a * 0.3, by + a], fill=0)


def make(size, kind):
    n = size * S
    m = Image.new("L", (n, n), 0)
    d = ImageDraw.Draw(m)
    w = max(2, round(n * 0.07))
    if kind == "following":
        eye(d, n, w, "ring")
    elif kind == "synced":
        eye(d, n, w, "solid")
    elif kind == "error":
        eye(d, n, w, "ring", slash=True)
    elif kind == "update":
        eye(d, n, w, "solid")
        badge_arrow(d, n, w)
    m = m.resize((size, size), Image.LANCZOS)
    img = Image.new("RGBA", (size, size), (0, 0, 0, 255))
    img.putalpha(m)
    return img


os.makedirs(OUT, exist_ok=True)
for kind in ["following", "synced", "error", "update"]:
    make(22, kind).save(os.path.join(OUT, f"watcher-{kind}@1x.png"))
    make(44, kind).save(os.path.join(OUT, f"watcher-{kind}.png"))

# App icon: dark rounded square with a light eye (colour, for Finder/Dock only; the menu bar uses the template set).
N = 1024
bg = Image.new("RGBA", (N, N), (0, 0, 0, 0))
ImageDraw.Draw(bg).rounded_rectangle([40, 40, N - 40, N - 40], radius=200, fill=(24, 32, 48, 255))
glyph = make(N, "synced")
bg.paste(Image.new("RGBA", (N, N), (235, 242, 255, 255)), (0, 0), glyph.getchannel("A"))
bg.save(os.path.join(OUT, "app-icon-1024.png"))
