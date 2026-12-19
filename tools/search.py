#!/usr/bin/env python3
"""Search the codex. Because every entry is structured data, you can query it:

    python tools/search.py kerberoast          # free-text
    python tools/search.py --attack T1003      # by ATT&CK id
    python tools/search.py --category cloud     # by category
    python tools/search.py --tag smb            # by tag
    python tools/search.py --platform windows   # by platform
"""
from __future__ import annotations

import argparse
from pathlib import Path

from codex import CATEGORIES, ROOT, iter_entries, parse


def main() -> int:
    ap = argparse.ArgumentParser(prog="search.py", description="Query the codex.")
    ap.add_argument("query", nargs="?", default="", help="free-text match on title/overview/tags/tools")
    ap.add_argument("--attack"); ap.add_argument("--category", choices=list(CATEGORIES))
    ap.add_argument("--tag"); ap.add_argument("--platform")
    a = ap.parse_args()

    hits = 0
    for p in iter_entries():
        meta, body = parse(p.read_text(encoding="utf-8"))
        if a.category and meta["category"] != a.category:
            continue
        if a.attack and a.attack not in meta.get("attack", []):
            continue
        if a.tag and a.tag not in meta.get("tags", []):
            continue
        if a.platform and a.platform not in meta.get("platforms", []):
            continue
        if a.query:
            hay = " ".join([meta["title"], body] + meta.get("tags", []) + meta.get("tools", [])).lower()
            if a.query.lower() not in hay:
                continue
        attack = ", ".join(meta.get("attack", [])) or "—"
        rel = p.relative_to(ROOT).as_posix()
        print(f"{meta['id']:<28} {attack:<20} {meta['title']}")
        print(f"    {rel}")
        hits += 1
    print(f"\n{hits} match(es)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
