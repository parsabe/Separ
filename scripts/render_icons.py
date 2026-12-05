#!/usr/bin/env python3
"""Render flat SVG shield-and-ember logos to crisp anti-aliased PNGs and .ico.

Reads packaging/separ.svg and packaging/separ-dark.svg (flat cubic-Bezier paths,
no gradients) and writes:
  - packaging/icons/separ-{16,32,64,128,256,512}.png
  - packaging/icons/separ-dark-{16,32,64,128,256,512}.png
  - packaging/separ.ico (16, 32, 48, 64, 128, 256 multi-frame RGBA)
  - app/src-tauri/icons/{32x32.png,128x128.png,128x128@2x.png,icon.png,icon.ico}
"""

from __future__ import annotations

import re
import shutil
import xml.etree.ElementTree as ET
from pathlib import Path

from PIL import Image, ImageDraw

ROOT = Path(__file__).resolve().parent.parent
PACKAGING = ROOT / "packaging"
ICONS_DIR = PACKAGING / "icons"
TAURI_ICONS = ROOT / "app" / "src-tauri" / "icons"
SIZES = (16, 32, 64, 128, 256, 512)
TOKEN_RE = re.compile(r"[MmLlVvHhCcZz]|[-+]?(?:\d+\.?\d*|\.\d+)")


def _cubic(
    p0: tuple[float, float],
    p1: tuple[float, float],
    p2: tuple[float, float],
    p3: tuple[float, float],
    steps: int = 28,
) -> list[tuple[float, float]]:
    pts: list[tuple[float, float]] = []
    for i in range(1, steps + 1):
        t = i / steps
        mt = 1.0 - t
        x = mt**3 * p0[0] + 3 * mt**2 * t * p1[0] + 3 * mt * t**2 * p2[0] + t**3 * p3[0]
        y = mt**3 * p0[1] + 3 * mt**2 * t * p1[1] + 3 * mt * t**2 * p2[1] + t**3 * p3[1]
        pts.append((x, y))
    return pts


def parse_svg_paths(svg_path: Path) -> tuple[float, list[tuple[str, list[tuple[float, float]]]]]:
    """Return (viewbox_size, [(fill_hex, polygon_points), ...]) for a flat path SVG."""
    root = ET.fromstring(svg_path.read_text(encoding="utf-8"))
    vb = [float(v) for v in (root.attrib.get("viewBox") or "0 0 128 128").split()]
    vb_size = vb[2]
    layers: list[tuple[str, list[tuple[float, float]]]] = []

    for elem in root.iter():
        if not elem.tag.endswith("path"):
            continue
        d = elem.attrib.get("d", "")
        fill = elem.attrib.get("fill", "#000000")
        tokens = TOKEN_RE.findall(d)
        idx = 0
        cmd = ""
        cur = (0.0, 0.0)
        start = (0.0, 0.0)
        pts: list[tuple[float, float]] = []
        while idx < len(tokens):
            tok = tokens[idx]
            if tok.isalpha():
                cmd = tok
                idx += 1
                if cmd in ("Z", "z"):
                    if pts and pts[-1] != start:
                        pts.append(start)
                    cur = start
                continue
            if cmd == "M":
                cur = (float(tokens[idx]), float(tokens[idx + 1]))
                start = cur
                pts.append(cur)
                idx += 2
                cmd = "L"
            elif cmd == "L":
                cur = (float(tokens[idx]), float(tokens[idx + 1]))
                pts.append(cur)
                idx += 2
            elif cmd == "H":
                cur = (float(tokens[idx]), cur[1])
                pts.append(cur)
                idx += 1
            elif cmd == "V":
                cur = (cur[0], float(tokens[idx]))
                pts.append(cur)
                idx += 1
            elif cmd == "C":
                p1 = (float(tokens[idx]), float(tokens[idx + 1]))
                p2 = (float(tokens[idx + 2]), float(tokens[idx + 3]))
                p3 = (float(tokens[idx + 4]), float(tokens[idx + 5]))
                pts.extend(_cubic(cur, p1, p2, p3))
                cur = p3
                idx += 6
            else:
                raise ValueError(f"Unsupported SVG path command {cmd!r} in {svg_path.name}")
        layers.append((fill, pts))
    return vb_size, layers


def _rgba(hex_color: str) -> tuple[int, int, int, int]:
    h = hex_color.lstrip("#")
    return (int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16), 255)


def render_svg(svg_path: Path, size: int) -> Image.Image:
    vb_size, layers = parse_svg_paths(svg_path)
    supersample = max(4, 1024 // max(size, 1))
    canvas_px = size * supersample
    scale = canvas_px / vb_size
    img = Image.new("RGBA", (canvas_px, canvas_px), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)
    for fill, pts in layers:
        scaled = [(x * scale, y * scale) for x, y in pts]
        draw.polygon(scaled, fill=_rgba(fill))
    return img.resize((size, size), Image.Resampling.LANCZOS)


def main() -> int:
    ICONS_DIR.mkdir(parents=True, exist_ok=True)
    TAURI_ICONS.mkdir(parents=True, exist_ok=True)

    light_svg = PACKAGING / "separ.svg"
    dark_svg = PACKAGING / "separ-dark.svg"

    light_frames: dict[int, Image.Image] = {}
    for s in (*SIZES, 48):
        light_frames[s] = render_svg(light_svg, s)

    for s in SIZES:
        light_out = ICONS_DIR / f"separ-{s}.png"
        light_frames[s].save(light_out, format="PNG", optimize=True)
        dark_out = ICONS_DIR / f"separ-dark-{s}.png"
        render_svg(dark_svg, s).save(dark_out, format="PNG", optimize=True)

    ico_path = PACKAGING / "separ.ico"
    ico_sizes = [(16, 16), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)]
    light_frames[256].save(
        ico_path,
        format="ICO",
        sizes=ico_sizes,
        append_images=[light_frames[s] for s, _ in ico_sizes[:-1]],
    )

    # Tauri bundle icon convention
    light_frames[32].save(TAURI_ICONS / "32x32.png", format="PNG", optimize=True)
    light_frames[128].save(TAURI_ICONS / "128x128.png", format="PNG", optimize=True)
    light_frames[256].save(TAURI_ICONS / "128x128@2x.png", format="PNG", optimize=True)
    light_frames[512].save(TAURI_ICONS / "icon.png", format="PNG", optimize=True)
    shutil.copy2(ico_path, TAURI_ICONS / "icon.ico")

    print(
        f"Rendered {len(SIZES) * 2} PNGs in {ICONS_DIR.relative_to(ROOT)}, "
        f"{ico_path.relative_to(ROOT)}, and Tauri icons in {TAURI_ICONS.relative_to(ROOT)}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
