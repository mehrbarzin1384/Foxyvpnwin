"""Generate the FoxyVPN fox logo (PNG + multi-size ICO) at build time.

The logo is drawn from code so no binary assets need to be committed to git:
CI (and local builds) run this script before packaging with PyInstaller.

Requires Pillow (build-time only):  pip install pillow
"""
from __future__ import annotations

from pathlib import Path

from PIL import Image, ImageDraw

BASE = Path(__file__).resolve().parent.parent
ASSETS = BASE / "assets"
S = 1024  # master canvas size; everything is drawn at this scale then downscaled

# Palette
BG_TOP = (38, 24, 64)       # deep purple
BG_BOTTOM = (16, 14, 30)    # near-black violet
ORANGE = (255, 106, 42)     # fox orange
ORANGE_LIGHT = (255, 158, 69)
ORANGE_DEEP = (224, 72, 16)
ORANGE_DARK = (176, 48, 10)
CREAM = (255, 241, 224)
CREAM_SHADE = (245, 214, 182)
PURPLE = (124, 77, 255)
PINK = (255, 122, 156)
INK = (26, 18, 38)


def _lerp(a: tuple, b: tuple, t: float) -> tuple:
    return tuple(int(a[i] + (b[i] - a[i]) * t) for i in range(3))


def draw_logo(size: int = S) -> Image.Image:
    img = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)

    # --- Background: vertical purple gradient, rounded corners ---
    grad = Image.new("RGBA", (S, S))
    gd = ImageDraw.Draw(grad)
    for y in range(S):
        gd.line([(0, y), (S, y)], fill=_lerp(BG_TOP, BG_BOTTOM, y / S) + (255,))
    mask = Image.new("L", (S, S), 0)
    ImageDraw.Draw(mask).rounded_rectangle([8, 8, S - 8, S - 8], radius=210, fill=255)
    img.paste(grad, (0, 0), mask)
    d = ImageDraw.Draw(img)

    # Soft orange glow behind the head
    glow = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    gd2 = ImageDraw.Draw(glow)
    for r in range(360, 0, -12):
        alpha = int(46 * (1 - r / 360))
        gd2.ellipse([512 - r, 500 - r, 512 + r, 500 + r], fill=ORANGE + (alpha,))
    img.alpha_composite(glow)
    d = ImageDraw.Draw(img)

    cx = 512
    # --- Ears (behind face) ---
    # Left ear: outer deep orange, inner purple/pink
    d.polygon([(238, 128), (452, 356), (272, 452)], fill=ORANGE_DEEP)
    d.polygon([(238, 128), (452, 356), (360, 300)], fill=ORANGE)
    d.polygon([(292, 224), (408, 348), (322, 398)], fill=PURPLE)
    d.polygon([(292, 224), (408, 348), (356, 316)], fill=PINK)
    # Right ear (mirror)
    d.polygon([(786, 128), (572, 356), (752, 452)], fill=ORANGE_DEEP)
    d.polygon([(786, 128), (572, 356), (664, 300)], fill=ORANGE)
    d.polygon([(732, 224), (616, 348), (702, 398)], fill=PURPLE)
    d.polygon([(732, 224), (616, 348), (668, 316)], fill=PINK)

    # --- Face base: wide cheeks tapering to a pointed chin ---
    face = [(272, 392), (752, 392), (700, 612), (512, 892), (324, 612)]
    d.polygon(face, fill=ORANGE)

    # Forehead facet (lighter, centre)
    d.polygon([(360, 372), (664, 372), (512, 560)], fill=ORANGE_LIGHT)
    # Side facets (deeper) for a low-poly look
    d.polygon([(272, 392), (360, 372), (512, 560), (324, 612)], fill=ORANGE_DEEP)
    d.polygon([(752, 392), (664, 372), (512, 560), (700, 612)], fill=ORANGE_DEEP)
    d.polygon([(272, 392), (324, 612), (408, 640), (360, 430)], fill=ORANGE_DARK)
    d.polygon([(752, 392), (700, 612), (616, 640), (664, 430)], fill=ORANGE_DARK)

    # --- Cream cheeks / muzzle ---
    # Left cheek sweeping into the muzzle
    d.polygon([(324, 612), (512, 560), (512, 892)], fill=CREAM)
    d.polygon([(700, 612), (512, 560), (512, 892)], fill=CREAM_SHADE)
    # Re-cut orange nose bridge over the cream
    d.polygon([(452, 548), (572, 548), (512, 768)], fill=ORANGE)
    d.polygon([(452, 548), (512, 548), (512, 768)], fill=ORANGE_LIGHT)

    # --- Eyes: sharp, confident slits with a highlight ---
    for ex, flip in ((404, 1), (620, -1)):
        # almond eye
        d.polygon(
            [(ex - 62 * flip, 512), (ex, 478), (ex + 62 * flip, 512), (ex, 540)],
            fill=INK,
        )
        d.ellipse([ex - 10, 496, ex + 12, 518], fill=(255, 255, 255))

    # --- Nose ---
    d.polygon([(462, 756), (562, 756), (512, 824)], fill=INK)
    d.polygon([(462, 756), (512, 756), (512, 824)], fill=(52, 38, 72))
    # mouth line
    d.line([(512, 824), (512, 852)], fill=INK, width=10)

    if size != S:
        img = img.resize((size, size), Image.LANCZOS)
    return img


def main() -> None:
    ASSETS.mkdir(parents=True, exist_ok=True)
    master = draw_logo(S)
    png_path = ASSETS / "logo.png"
    ico_path = ASSETS / "logo.ico"
    master.save(png_path)
    master.save(
        ico_path,
        format="ICO",
        sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)],
    )
    print(f"Wrote {png_path} and {ico_path}")


if __name__ == "__main__":
    main()
