#!/usr/bin/env python3
"""Validate every technique entry against the schema. Exit non-zero on any error.
Run in CI and locally:  python tools/validate.py
"""
from __future__ import annotations

import sys
from collections import Counter

from codex import CATEGORIES, ID_RE, iter_entries, parse, validate_file


def main() -> int:
    entries = iter_entries()
    if not entries:
        print("no entries found under techniques/")
        return 1
    errors = []
    ids = Counter()
    for p in entries:
        errs = validate_file(p)
        errors.extend(errs)
        if not errs:
            meta, _ = parse(p.read_text(encoding="utf-8"))
            ids[meta["id"]] += 1

    dupes = [i for i, n in ids.items() if n > 1]
    for d in dupes:
        errors.append(f"duplicate id: {d}")

    if errors:
        print(f"FAIL — {len(errors)} problem(s):\n")
        for e in errors:
            print(f"  - {e}")
        return 1

    by_cat = Counter(p.parent.name for p in entries)
    print(f"OK — {len(entries)} entries valid across {len(by_cat)} categories")
    for cat in CATEGORIES:
        if by_cat.get(cat):
            print(f"  {cat:<22} {by_cat[cat]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
