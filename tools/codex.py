"""Shared model for offsec-codex technique entries.

An entry is a Markdown file with YAML front-matter under techniques/<category>/.
This module defines the schema, parses/validates entries, and renders a
structured entry dict into the canonical Markdown layout so every entry looks
identical regardless of who wrote it.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Dict, List, Tuple

import yaml  # dev/CI dependency only; the content itself has no dependencies

# Ordered categories (folders). Aligned to MITRE ATT&CK tactics, plus three
# domain buckets red teams / VAPT engagements always need.
CATEGORIES: Dict[str, str] = {
    "reconnaissance":      "Reconnaissance",
    "initial-access":      "Initial Access",
    "execution":           "Execution",
    "persistence":         "Persistence",
    "privilege-escalation":"Privilege Escalation",
    "credential-access":   "Credential Access",
    "discovery":           "Discovery",
    "lateral-movement":    "Lateral Movement",
    "tunneling-pivoting":  "Tunneling & Pivoting",
    "collection":          "Collection",
    "command-and-control": "Command & Control",
    "web-application":     "Web Application (VAPT)",
    "active-directory":    "Active Directory",
    "cloud":               "Cloud",
}
RISKS = ["low", "medium", "high"]
PLATFORMS = ["linux", "windows", "macos", "network", "web", "cloud", "ad", "container", "any"]

REQUIRED_SECTIONS = ["Overview", "Commands", "Detection & OPSEC", "Remediation", "References"]
ID_RE = re.compile(r"^[A-Z]{2,}-[A-Z0-9-]+$")
ATTACK_RE = re.compile(r"^T\d{4}(\.\d{3})?$")
REQUIRED_META = ["id", "title", "category", "attack", "platforms", "tags", "tools", "risk"]

ROOT = Path(__file__).resolve().parent.parent
TECH_DIR = ROOT / "techniques"


# ------------------------------------------------------------------ parsing ---
def parse(text: str) -> Tuple[dict, str]:
    """Split a file into (front-matter dict, body)."""
    if not text.startswith("---"):
        raise ValueError("file does not start with a '---' front-matter block")
    parts = text.split("---", 2)
    if len(parts) < 3:
        raise ValueError("front-matter block is not closed with '---'")
    if len(parts[1]) > 16384:
        raise ValueError("front-matter block is too large")
    meta = yaml.safe_load(parts[1]) or {}
    if not isinstance(meta, dict):
        raise ValueError("front-matter is not a mapping")
    return meta, parts[2].lstrip("\n")


def iter_entries() -> List[Path]:
    if not TECH_DIR.exists():
        return []
    return sorted(TECH_DIR.glob("*/*.md"))


# --------------------------------------------------------------- validation ---
def validate_file(path: Path) -> List[str]:
    errs: List[str] = []
    try:
        meta, body = parse(path.read_text(encoding="utf-8"))
    except Exception as e:  # noqa: BLE001
        return [f"{path}: cannot parse: {e}"]

    rel_cat = path.parent.name
    for k in REQUIRED_META:
        if k not in meta:
            errs.append(f"{path}: missing front-matter key '{k}'")
    if errs:
        return errs

    if not ID_RE.match(str(meta["id"])):
        errs.append(f"{path}: id '{meta['id']}' must match {ID_RE.pattern}")
    if meta["category"] not in CATEGORIES:
        errs.append(f"{path}: category '{meta['category']}' not in {list(CATEGORIES)}")
    if meta["category"] != rel_cat:
        errs.append(f"{path}: category '{meta['category']}' != folder '{rel_cat}'")
    if meta["risk"] not in RISKS:
        errs.append(f"{path}: risk '{meta['risk']}' not in {RISKS}")
    for field in ("attack", "platforms", "tags", "tools"):
        if not isinstance(meta.get(field), list):
            errs.append(f"{path}: '{field}' must be a list")
    for a in meta.get("attack", []) if isinstance(meta.get("attack"), list) else []:
        if not ATTACK_RE.match(str(a)):
            errs.append(f"{path}: attack id '{a}' must look like T1234 or T1234.001")
    for p in meta.get("platforms", []) if isinstance(meta.get("platforms"), list) else []:
        if p not in PLATFORMS:
            errs.append(f"{path}: platform '{p}' not in {PLATFORMS}")

    for sec in REQUIRED_SECTIONS:
        if not re.search(rf"(?m)^##\s+{re.escape(sec)}\s*$", body):
            errs.append(f"{path}: missing required section '## {sec}'")
    if "```" not in body:
        errs.append(f"{path}: Commands section should contain a fenced code block")
    return errs


# ------------------------------------------------------------------ render ----
def _ylist(items) -> str:
    return "[" + ", ".join(json.dumps(str(i)) for i in (items or [])) + "]"


def render(entry: dict) -> str:
    """Render a structured entry dict into canonical Markdown.

    Expected keys: id, title, category, attack, platforms, tags, tools, risk,
    overview, commands (list of {cmd, note}), opsec, remediation, references.
    """
    fm = [
        "---",
        f"id: {entry['id']}",
        f"title: {json.dumps(entry['title'])}",
        f"category: {entry['category']}",
        f"attack: {_ylist(entry.get('attack'))}",
        f"platforms: {_ylist(entry.get('platforms'))}",
        f"tags: {_ylist(entry.get('tags'))}",
        f"tools: {_ylist(entry.get('tools'))}",
        f"risk: {entry['risk']}",
        "---",
        "",
    ]
    attack = ", ".join(entry.get("attack") or []) or "—"
    cat = CATEGORIES.get(entry["category"], entry["category"])
    plats = ", ".join(entry.get("platforms") or []) or "—"
    body = [
        f"# {entry['title']}",
        "",
        f"> **ATT&CK:** {attack} · **Category:** {cat} · **Platforms:** {plats} · **OPSEC risk:** {entry['risk']}",
        "",
        "## Overview",
        "",
        entry.get("overview", "").strip(),
        "",
        "## Commands",
        "",
        "```bash",
    ]
    for c in entry.get("commands", []):
        note = (c.get("note") or "").strip()
        if note:
            body.append(f"# {note}")
        body.append((c.get("cmd") or "").strip())
    body += [
        "```",
        "",
        "## Detection & OPSEC",
        "",
        entry.get("opsec", "").strip(),
        "",
        "## Remediation",
        "",
        entry.get("remediation", "").strip(),
        "",
        "## References",
        "",
    ]
    refs = entry.get("references") or []
    body += [f"- {r}" for r in refs] if refs else ["- (add references)"]
    body.append("")
    return "\n".join(fm) + "\n".join(body) + "\n"


def slug(title: str) -> str:
    s = re.sub(r"[^a-z0-9]+", "-", title.lower()).strip("-")
    return s or "entry"
