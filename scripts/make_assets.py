#!/usr/bin/env python3
"""Generates the Bastion brand assets (application icon, installer bitmaps).

    python scripts/make_assets.py

Outputs (committed to the repository):
    assets/bastion.ico          multi-resolution application icon
    assets/logo.png             256x256 logo for documentation
    installer/banner.bmp        493x58  WiX dialog banner
    installer/dialog.bmp        493x312 WiX welcome/finish background
"""
import math
import pathlib

from PIL import Image, ImageDraw, ImageFilter, ImageFont

ROOT = pathlib.Path(__file__).resolve().parent.parent
ACCENT_TOP = (139, 108, 255)
ACCENT_BOTTOM = (91, 58, 230)
DARK = (24, 21, 48)


def lerp(a, b, t):
    return tuple(int(round(a[i] + (b[i] - a[i]) * t)) for i in range(len(a)))


def shield_points(cx, top, w, h, steps=48):
    """Heater shield: slightly arched top, straight sides, curved to a bottom point."""
    half = w / 2
    side = h * 0.42          # straight part of the sides
    pts = []
    # arched top edge (left -> right)
    for i in range(steps + 1):
        t = i / steps
        x = cx - half + w * t
        y = top + h * 0.035 * math.sin(math.pi * t)
        pts.append((x, y))
    # right side: straight, then quadratic curve to the point
    pts.append((cx + half, top + side))
    p0, p1, p2 = (cx + half, top + side), (cx + half, top + h * 0.80), (cx, top + h)
    for i in range(1, steps + 1):
        t = i / steps
        x = (1 - t) ** 2 * p0[0] + 2 * (1 - t) * t * p1[0] + t ** 2 * p2[0]
        y = (1 - t) ** 2 * p0[1] + 2 * (1 - t) * t * p1[1] + t ** 2 * p2[1]
        pts.append((x, y))
    # left side mirrored (point -> top-left)
    for i in range(steps - 1, -1, -1):
        t = i / steps
        x = (1 - t) ** 2 * (cx - half) + 2 * (1 - t) * t * (cx - half) + t ** 2 * cx
        y = (1 - t) ** 2 * (top + side) + 2 * (1 - t) * t * (top + h * 0.80) + t ** 2 * (top + h)
        pts.append((x, y))
    return pts


def draw_mark(size, rounded=True):
    """Purple rounded tile with a white shield and an accent check."""
    s = size * 4  # supersample
    img = Image.new("RGBA", (s, s), (0, 0, 0, 0))
    grad = Image.new("RGBA", (s, s))
    gd = ImageDraw.Draw(grad)
    for y in range(s):
        gd.line([(0, y), (s, y)], fill=lerp(ACCENT_TOP, ACCENT_BOTTOM, y / (s - 1)) + (255,))
    mask = Image.new("L", (s, s), 0)
    md = ImageDraw.Draw(mask)
    radius = int(s * 0.22) if rounded else 0
    md.rounded_rectangle([0, 0, s - 1, s - 1], radius=radius, fill=255)
    img.paste(grad, (0, 0), mask)

    d = ImageDraw.Draw(img)
    sw, sh = s * 0.54, s * 0.64
    top = s * 0.17
    d.polygon(shield_points(s / 2, top, sw, sh), fill=(255, 255, 255, 255))
    inset = s * 0.055
    d.polygon(shield_points(s / 2, top + inset, sw - 2 * inset * 1.15, sh - inset * 2.3), fill=ACCENT_BOTTOM + (255,))
    # check mark centred in the inner shield
    lw = max(4, int(s * 0.07))
    cx, cy = s / 2, top + sh * 0.44
    c = [(cx - s * 0.105, cy + s * 0.005), (cx - s * 0.025, cy + s * 0.085), (cx + s * 0.115, cy - s * 0.075)]
    d.line(c, fill=(255, 255, 255, 255), width=lw, joint="curve")
    for p in (c[0], c[2]):
        d.ellipse([p[0] - lw / 2, p[1] - lw / 2, p[0] + lw / 2, p[1] + lw / 2], fill=(255, 255, 255, 255))
    return img.resize((size, size), Image.LANCZOS)


def font(size, bold=False):
    candidates = [
        "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf" if bold else "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
        "C:/Windows/Fonts/segoeuib.ttf" if bold else "C:/Windows/Fonts/segoeui.ttf",
    ]
    for c in candidates:
        try:
            return ImageFont.truetype(c, size)
        except OSError:
            continue
    return ImageFont.load_default()


def main():
    assets = ROOT / "assets"
    installer = ROOT / "installer"
    assets.mkdir(exist_ok=True)
    installer.mkdir(exist_ok=True)

    sizes = [16, 20, 24, 32, 40, 48, 64, 128, 256]
    big = draw_mark(256)
    big.save(assets / "logo.png")
    big.save(assets / "bastion.ico", sizes=[(n, n) for n in sizes])

    # WiX banner (top strip of most dialogs): light background, mark on the right.
    banner = Image.new("RGB", (493, 58), (255, 255, 255))
    bd = ImageDraw.Draw(banner)
    for x in range(493):
        t = max(0.0, (x - 300) / 193)
        bd.line([(x, 0), (x, 57)], fill=lerp((255, 255, 255), (238, 234, 255), t))
    mark = draw_mark(40)
    banner.paste(mark, (493 - 52, 9), mark)
    banner.save(installer / "banner.bmp")

    # WiX dialog background: brand panel on the left 164 px, white content area.
    dialog = Image.new("RGB", (493, 312), (255, 255, 255))
    dd = ImageDraw.Draw(dialog)
    for y in range(312):
        dd.line([(0, y), (163, y)], fill=lerp(DARK, (52, 38, 120), y / 311))
    glow = Image.new("RGBA", (164, 312), (0, 0, 0, 0))
    gd = ImageDraw.Draw(glow)
    gd.ellipse([-60, 150, 220, 430], fill=ACCENT_BOTTOM + (90,))
    glow = glow.filter(ImageFilter.GaussianBlur(30))
    dialog.paste(glow, (0, 0), glow)
    mark = draw_mark(64)
    dialog.paste(mark, (50, 40), mark)
    dd.text((82, 122), "BASTION", font=font(17, True), fill=(255, 255, 255), anchor="mm")
    dd.text((82, 144), "Endpoint Security", font=font(11), fill=(200, 194, 235), anchor="mm")
    dd.text((82, 290), "EDR + EPP", font=font(10, True), fill=(160, 150, 210), anchor="mm")
    dialog.save(installer / "dialog.bmp")
    print("assets written")


if __name__ == "__main__":
    main()
