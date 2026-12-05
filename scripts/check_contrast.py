#!/usr/bin/env python3
"""Verify WCAG 2.1 AA contrast (>= 4.5:1) and forbid purple/violet/indigo across UI assets.

    python scripts/check_contrast.py [--tokens app/src/styles/tokens.css]

Exits 1 if:
  1. Any required text/background token pair in Light or Dark mode falls below 4.5:1.
  2. Any UI/logo/chart file uses purple, violet, or indigo hex values (hue 250..315 deg,
     saturation > 0.18) or forbidden utility class names (purple-*, violet-*, indigo-*).
"""

from __future__ import annotations

import argparse
import colorsys
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_TOKENS = ROOT / "app" / "src" / "styles" / "tokens.css"
MIN_CONTRAST = 4.5

# Every foreground/background combination rendered as text or status badge in Separ v3
REQUIRED_PAIRS: tuple[tuple[str, str], ...] = (
    ("--text", "--bg"),
    ("--text", "--surface"),
    ("--text", "--surface-2"),
    ("--text-muted", "--bg"),
    ("--text-muted", "--surface"),
    ("--text-muted", "--surface-2"),
    ("--primary", "--bg"),
    ("--primary", "--surface"),
    ("--primary", "--surface-2"),
    ("--primary", "--primary-soft"),
    ("--on-primary", "--primary"),
    ("--on-primary", "--primary-hover"),
    ("--allow", "--bg"),
    ("--allow", "--surface"),
    ("--allow", "--allow-soft"),
    ("--hold", "--bg"),
    ("--hold", "--surface"),
    ("--hold", "--hold-soft"),
    ("--block", "--bg"),
    ("--block", "--surface"),
    ("--block", "--block-soft"),
    ("--info", "--bg"),
    ("--info", "--surface"),
    ("--info", "--info-soft"),
)

HEX_RE = re.compile(r"#([0-9A-Fa-f]{6}|[0-9A-Fa-f]{3})\b")
FORBIDDEN_CLASS_RE = re.compile(
    r"\b(?:bg|text|border|ring|fill|stroke|from|via|to)-(?:purple|violet|indigo)-\d+\b",
    re.I,
)
UI_SCAN_PATHS: tuple[str, ...] = (
    "app/src",
    "packaging/separ.svg",
    "packaging/separ-dark.svg",
    "src/refmon/live_ui.py",
    "documentation/make_figures.py",
)
SKIP_SCAN_DIRS = {"node_modules", "dist", "target", ".git", "__pycache__"}
SCAN_SUFFIXES = {".css", ".ts", ".tsx", ".js", ".jsx", ".html", ".svg", ".py"}


def expand_hex(raw: str) -> str:
    h = raw.lstrip("#")
    if len(h) == 3:
        h = "".join(ch * 2 for ch in h)
    return f"#{h.upper()}"


def hex_to_rgb(hex_color: str) -> tuple[int, int, int]:
    h = expand_hex(hex_color).lstrip("#")
    return int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16)


def relative_luminance(hex_color: str) -> float:
    r, g, b = hex_to_rgb(hex_color)
    channels = []
    for c in (r, g, b):
        s = c / 255.0
        channels.append(s / 12.92 if s <= 0.04045 else ((s + 0.055) / 1.055) ** 2.4)
    return 0.2126 * channels[0] + 0.7152 * channels[1] + 0.0722 * channels[2]


def contrast_ratio(fg: str, bg: str) -> float:
    l1 = relative_luminance(fg)
    l2 = relative_luminance(bg)
    lighter, darker = max(l1, l2), min(l1, l2)
    return (lighter + 0.05) / (darker + 0.05)


def is_purple_violet_indigo(hex_color: str) -> bool:
    """True when a colour's HSV hue lies in the indigo/violet/purple band [235, 315] deg
    with chromatic saturation > 0.22 and value > 0.18 (excluding dark slate neutrals)."""
    r, g, b = (c / 255.0 for c in hex_to_rgb(hex_color))
    h, s, v = colorsys.rgb_to_hsv(r, g, b)
    hue_deg = h * 360.0
    return 235.0 <= hue_deg <= 315.0 and s > 0.22 and v > 0.18


def parse_themes(css_text: str) -> dict[str, dict[str, str]]:
    """Extract CSS custom-property hex maps for light and dark themes."""
    cleaned = re.sub(r"/\*.*?\*/", "", css_text, flags=re.S)
    themes: dict[str, dict[str, str]] = {"light": {}, "dark": {}}
    for match in re.finditer(r"([^{}]+)\{([^{}]*)\}", cleaned):
        selector = match.group(1).strip()
        body = match.group(2)
        target = (
            "dark"
            if 'data-theme="dark"' in selector
            else ("light" if (":root" in selector or 'data-theme="light"' in selector) else None)
        )
        if target is None:
            continue
        for decl in re.finditer(r"(--[a-z0-9-]+)\s*:\s*(#[0-9A-Fa-f]{3,6})\b", body):
            themes[target][decl.group(1)] = expand_hex(decl.group(2))
    return themes


def check_tokens(tokens_path: Path) -> list[str]:
    themes = parse_themes(tokens_path.read_text(encoding="utf-8"))
    failures: list[str] = []
    for theme_name in ("light", "dark"):
        palette = themes.get(theme_name, {})
        if not palette:
            failures.append(f"{theme_name}: no CSS colour tokens found in {tokens_path}")
            continue
        for token, val in sorted(palette.items()):
            if is_purple_violet_indigo(val):
                failures.append(f"{theme_name} {token}={val}: forbidden purple/violet/indigo hue")
        for fg_tok, bg_tok in REQUIRED_PAIRS:
            if fg_tok not in palette or bg_tok not in palette:
                failures.append(f"{theme_name}: missing token {fg_tok} or {bg_tok}")
                continue
            ratio = contrast_ratio(palette[fg_tok], palette[bg_tok])
            if ratio < MIN_CONTRAST:
                failures.append(
                    f"{theme_name}: {fg_tok} ({palette[fg_tok]}) on {bg_tok} ({palette[bg_tok]}) "
                    f"= {ratio:.2f}:1 (< {MIN_CONTRAST}:1 WCAG AA)"
                )
    return failures


def scan_for_purple(paths: list[Path]) -> list[str]:
    offenders: list[str] = []
    for base in paths:
        if not base.exists():
            continue
        files = (
            [base]
            if base.is_file()
            else [
                p
                for p in sorted(base.rglob("*"))
                if p.is_file() and p.suffix in SCAN_SUFFIXES and not (set(p.parts) & SKIP_SCAN_DIRS)
            ]
        )
        for file_path in files:
            text = file_path.read_text(encoding="utf-8", errors="ignore")
            rel = file_path.relative_to(ROOT) if file_path.is_relative_to(ROOT) else file_path
            for lineno, line in enumerate(text.splitlines(), 1):
                for m in HEX_RE.finditer(line):
                    hx = expand_hex(m.group(0))
                    if is_purple_violet_indigo(hx):
                        offenders.append(f"{rel}:{lineno}: forbidden purple/violet/indigo hex {hx}")
                for cm in FORBIDDEN_CLASS_RE.finditer(line):
                    offenders.append(
                        f"{rel}:{lineno}: forbidden purple/violet/indigo class {cm.group(0)!r}"
                    )
    return offenders


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tokens", default=str(DEFAULT_TOKENS))
    parser.add_argument("--scan", nargs="*", default=None)
    args = parser.parse_args(argv)

    tokens_path = Path(args.tokens)
    scan_targets = (
        [Path(p) for p in args.scan]
        if args.scan is not None
        else [ROOT / rel for rel in UI_SCAN_PATHS]
    )

    contrast_failures = check_tokens(tokens_path)
    purple_failures = scan_for_purple(scan_targets)
    themes = parse_themes(tokens_path.read_text(encoding="utf-8"))

    for theme_name in ("light", "dark"):
        palette = themes.get(theme_name, {})
        ratios = [
            contrast_ratio(palette[fg], palette[bg])
            for fg, bg in REQUIRED_PAIRS
            if fg in palette and bg in palette
        ]
        worst = min(ratios) if ratios else 0.0
        print(
            f"WCAG AA [{theme_name:5s}]: {len(ratios):2d}/{len(REQUIRED_PAIRS)} pairs checked, "
            f"minimum contrast = {worst:.2f}:1 (threshold >= {MIN_CONTRAST:.1f}:1)"
        )

    for err in [*contrast_failures, *purple_failures]:
        print(f"FAIL: {err}", file=sys.stderr)

    if contrast_failures or purple_failures:
        return 1
    print("Colour & contrast check: PASS (zero WCAG AA violations, zero purple/violet/indigo)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
