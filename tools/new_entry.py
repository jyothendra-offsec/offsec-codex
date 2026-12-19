#!/usr/bin/env python3
"""Scaffold a new technique entry from the schema, so contributors never start
from a blank page.

    python tools/new_entry.py credential-access "Kerberoasting"
"""
from __future__ import annotations

import sys
from pathlib import Path

from codex import CATEGORIES, TECH_DIR, render, slug


def main() -> int:
    if len(sys.argv) < 3:
        print("usage: python tools/new_entry.py <category> \"<Title>\"")
        print("categories: " + ", ".join(CATEGORIES))
        return 2
    category, title = sys.argv[1], sys.argv[2]
    if category not in CATEGORIES:
        print(f"unknown category '{category}'. choose: {', '.join(CATEGORIES)}")
        return 2
    prefix = "".join(w[0] for w in category.split("-"))[:4].upper()
    entry = {
        "id": f"{prefix}-{slug(title).upper()}",
        "title": title, "category": category,
        "attack": ["T0000"], "platforms": ["any"], "tags": [], "tools": [],
        "risk": "medium",
        "overview": "What this technique does and when you'd use it.",
        "commands": [{"note": "describe the step", "cmd": "command --here <target>"}],
        "opsec": "What defenders see, what logs it generates, how to stay quiet.",
        "remediation": "How a defender prevents or detects this. (Required.)",
        "references": ["https://attack.mitre.org/techniques/T0000/"],
    }
    out = TECH_DIR / category / f"{slug(title)}.md"
    out.parent.mkdir(parents=True, exist_ok=True)
    if out.exists():
        print(f"refusing to overwrite {out}")
        return 1
    out.write_text(render(entry), encoding="utf-8")
    print(f"created {out} — edit it, then run: python tools/validate.py")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
