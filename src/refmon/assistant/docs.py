"""Local document retrieval with SQLite FTS5. Search terms are never persisted."""

from __future__ import annotations

import re
import sqlite3
from dataclasses import dataclass
from functools import lru_cache
from importlib.resources import files
from pathlib import Path


@dataclass(frozen=True)
class Section:
    doc: str
    section: str
    snippet: str


def _sections(doc: str, text: str):
    title = doc
    lines: list[str] = []
    for line in text.splitlines():
        heading = re.match(r"^#{1,6}\s+(.+)|^\\(?:sub)*section\*?\{(.+)\}\s*$", line)
        if heading:
            if lines:
                yield doc, title, "\n".join(lines)
            title = heading.group(1) or heading.group(2)
            lines = []
        else:
            lines.append(line)
    if lines:
        yield doc, title, "\n".join(lines)


@lru_cache(maxsize=1)
def _documents() -> tuple:
    repo = Path(__file__).resolve().parents[3]
    sources = []
    root = repo if (repo / "README.md").is_file() else files(__package__).joinpath("reference")
    docs = root.joinpath("docs")
    if docs.is_dir():
        sources.extend(
            (f"docs/{p.name}", p) for p in sorted(docs.iterdir()) if p.name.endswith(".md")
        )
    sources += [
        (name, root.joinpath(*name.split("/")))
        for name in ("README.md", "it-service-desk/guide.tex")
    ]
    sections = [
        section
        for name, path in sources
        if path.is_file()
        for section in _sections(name, path.read_text(encoding="utf-8"))
    ]
    # Render the actual help text, without subprocesses or platform-specific shell syntax.

    from argparse import _SubParsersAction

    from ..cli import build_parser

    parser = build_parser()
    sections.append(("separ --help", "separ --help", parser.format_help()))
    commands = next(
        action.choices for action in parser._actions if isinstance(action, _SubParsersAction)
    )
    for command in ("models", "chat", "setup", "policy", "health", "audit", "gui"):
        sections.append(
            ("separ --help", f"separ {command} --help", commands[command].format_help())
        )
    return tuple(sections)


def search(query: str, *, limit: int = 4, extra_sections: tuple = ()) -> list[Section]:
    terms = list(dict.fromkeys(re.findall(r"[^\W_]+", query, re.UNICODE)))[:24]
    if not terms:
        return []
    expression = " OR ".join(f'"{term}"' for term in terms)
    con = sqlite3.connect(":memory:")
    try:
        con.execute("CREATE VIRTUAL TABLE sections USING fts5(doc UNINDEXED, section, body)")
        con.executemany("INSERT INTO sections VALUES (?, ?, ?)", (*_documents(), *extra_sections))
        rows = con.execute(
            "SELECT doc, section, substr(body, 1, 900) FROM sections WHERE sections MATCH ? "
            "ORDER BY bm25(sections, 0, 3, 1), doc, section LIMIT ?",
            (expression, limit),
        )
        return [Section(*row) for row in rows]
    finally:
        con.close()
