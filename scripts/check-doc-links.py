#!/usr/bin/env python3
"""Check an mdBook build for missing chapters, local links, and anchors."""

from __future__ import annotations

import argparse
import re
import sys
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import unquote, urlsplit


class PageParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.links: list[str] = []
        self.ids: set[str] = set()

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = dict(attrs)
        if "id" in values and values["id"]:
            self.ids.add(values["id"])
        if tag == "a" and values.get("name"):
            self.ids.add(values["name"])
        for attribute in ("href", "src"):
            value = values.get(attribute)
            if value:
                self.links.append(value)


def parse_page(path: Path) -> PageParser:
    parser = PageParser()
    parser.feed(path.read_text(encoding="utf-8", errors="replace"))
    return parser


def check_summary(src: Path) -> list[str]:
    summary = src / "SUMMARY.md"
    if not summary.is_file():
        return [f"missing {summary}"]
    errors: list[str] = []
    link_pattern = re.compile(r"\[[^\]]*\]\(([^)]+)\)")
    for lineno, line in enumerate(summary.read_text(encoding="utf-8").splitlines(), 1):
        for match in link_pattern.finditer(line):
            target = match.group(1).strip()
            parsed = urlsplit(target)
            if parsed.scheme or parsed.netloc or not parsed.path:
                continue
            chapter = (src / unquote(parsed.path)).resolve()
            if not chapter.is_file():
                errors.append(f"{summary}:{lineno}: missing chapter {target}")
    return errors


def configured_site_path(book: Path) -> str:
    config = book.parent / "book.toml"
    if config.is_file():
        match = re.search(r'site-url\s*=\s*"([^"]+)"', config.read_text(encoding="utf-8"))
        if match:
            return urlsplit(match.group(1)).path or "/"
    return "/"


def check_book(book: Path) -> list[str]:
    root = book.resolve()
    if not (root / "index.html").is_file():
        return [f"{book}: missing index.html; run mdbook build first"]

    site_path = configured_site_path(book)
    pages: dict[Path, PageParser] = {}

    def page(path: Path) -> PageParser:
        resolved = path.resolve()
        if resolved not in pages:
            pages[resolved] = parse_page(resolved)
        return pages[resolved]

    errors: list[str] = []
    for html in sorted(root.rglob("*.html")):
        parser = page(html)
        for raw in parser.links:
            parsed = urlsplit(raw)
            if parsed.scheme or parsed.netloc or raw.startswith("//"):
                continue
            path = unquote(parsed.path)
            fragment = unquote(parsed.fragment)
            if path.startswith("/"):
                if site_path != "/" and not path.startswith(site_path):
                    continue
                relative = path[len(site_path):] if site_path != "/" else path.lstrip("/")
                target = (root / relative).resolve()
            else:
                target = html.resolve() if not path else (html.parent / path).resolve()
            try:
                target.relative_to(root)
            except ValueError:
                errors.append(f"{html}: link escapes book: {raw}")
                continue
            if target.is_dir():
                target = target / "index.html"
            if not target.is_file():
                errors.append(f"{html}: broken link: {raw}")
                continue
            if fragment and target.suffix == ".html" and fragment not in page(target).ids:
                errors.append(f"{html}: missing anchor: {raw}")
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("book", nargs="?", default="book", type=Path)
    parser.add_argument("--src", default="docs", type=Path)
    args = parser.parse_args()

    errors = check_summary(args.src) + check_book(args.book)
    if errors:
        print(f"documentation link check failed ({len(errors)} problems):", file=sys.stderr)
        for error in errors:
            print(f"  {error}", file=sys.stderr)
        return 1
    print("documentation links OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())