"""Phase V3-1: Visual design system, contrast checker, flat shield-and-ember logo, and icon assets."""

from __future__ import annotations

import importlib.util
import xml.etree.ElementTree as ET
from pathlib import Path

from PIL import Image

ROOT = Path(__file__).resolve().parent.parent


def _load_script(name: str):
    path = ROOT / "scripts" / name
    spec = importlib.util.spec_from_file_location(name.removesuffix(".py"), path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_tokens_pass_wcag_aa_and_have_no_purple_anywhere() -> None:
    cc = _load_script("check_contrast.py")
    assert cc.main([]) == 0


def test_contrast_checker_rejects_low_contrast_and_purple_hues(tmp_path: Path) -> None:
    cc = _load_script("check_contrast.py")
    assert cc.is_purple_violet_indigo("#7C3AED")
    assert cc.is_purple_violet_indigo("#6366F1")
    assert cc.is_purple_violet_indigo("#8B5CF6")
    assert not cc.is_purple_violet_indigo("#0E7490")
    assert not cc.is_purple_violet_indigo("#22D3EE")
    assert not cc.is_purple_violet_indigo("#EA580C")
    assert not cc.is_purple_violet_indigo("#0B1120")

    bad_css = tmp_path / "bad.css"
    bad_css.write_text(
        ":root { --bg: #FFFFFF; --surface: #FFFFFF; --surface-2: #F1F5F9; "
        "--text: #94A3B8; --text-muted: #CBD5E1; --primary: #7C3AED; }\n"
        '[data-theme="dark"] { --bg: #0B1120; --surface: #111827; --text: #1E293B; }\n',
        encoding="utf-8",
    )
    failures = cc.check_tokens(bad_css)
    assert any("WCAG AA" in f for f in failures)
    assert any("forbidden purple" in f for f in failures)


def test_flat_logos_and_rendered_icon_sets_present_and_refmon_removed() -> None:
    packaging = ROOT / "packaging"
    assert not (packaging / "refmon.svg").exists()
    assert not (packaging / "refmon.desktop").exists()
    assert (packaging / "separ.desktop").is_file()

    for svg_name in ("separ.svg", "separ-dark.svg"):
        svg_path = packaging / svg_name
        assert svg_path.is_file()
        root = ET.fromstring(svg_path.read_text(encoding="utf-8"))
        tags = {elem.tag.rsplit("}", 1)[-1] for elem in root.iter()}
        assert "linearGradient" not in tags
        assert "radialGradient" not in tags

    for size in (16, 32, 64, 128, 256, 512):
        for prefix in ("separ", "separ-dark"):
            png = packaging / "icons" / f"{prefix}-{size}.png"
            assert png.is_file(), f"missing {png}"
            with Image.open(png) as im:
                assert im.size == (size, size)

    ico = packaging / "separ.ico"
    assert ico.is_file()
    with Image.open(ico) as im:
        assert im.format == "ICO"

    tauri_icons = ROOT / "app" / "src-tauri" / "icons"
    for name in ("32x32.png", "128x128.png", "128x128@2x.png", "icon.png", "icon.ico"):
        assert (tauri_icons / name).is_file(), f"missing Tauri icon {name}"
