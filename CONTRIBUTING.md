# Contributing to offsec-codex

Thanks for helping build the field manual. Contributions are easy here because
every technique is **one structured file** validated by CI — you can't get the
format wrong without the build telling you.

## Add a technique in 3 steps

```bash
# 1. scaffold a new entry (pick a category — see tools/codex.py CATEGORIES)
python tools/new_entry.py credential-access "Kerberoasting"

# 2. fill in the fields it created under techniques/<category>/<slug>.md

# 3. validate + refresh the index, then open a PR
python tools/validate.py
python tools/build_index.py
```

Prefer a form? Open a **New technique** issue and a maintainer will scaffold it.

## What every entry must have

The CI validator (`tools/validate.py`) enforces all of this:

| Field | Rule |
|---|---|
| `id` | `PREFIX-SLUG`, uppercase, unique |
| `category` | one of the defined categories, and matches the folder |
| `attack` | real MITRE ATT&CK IDs (`T1234` or `T1234.001`) |
| `platforms` | subset of `linux, windows, macos, network, web, cloud, ad, container, any` |
| `risk` | `low` / `medium` / `high` (how noisy/detectable) |
| sections | `## Overview`, `## Commands`, `## Detection & OPSEC`, `## Remediation`, `## References` |

**`Remediation` and `Detection & OPSEC` are not optional.** This is a
purple-team resource: a technique without defensive guidance will be rejected.
Commands must be real and correct — parameterize targets with placeholders like
`<TARGET>`, `<LHOST>`, `<USER>`.

## Scope (please read)

In scope: publicly-documented techniques used in **authorized** penetration
tests, red-team engagements, VAPT, CTFs and training — the level of MITRE
ATT&CK, HackTricks and PayloadsAllTheThings.

Out of scope (PRs will be closed): data-destruction/ransomware, denial-of-service,
real malware source, 0-day weaponization, supply-chain compromise, techniques
whose only purpose is evading detection for criminal use, and anything targeting
a specific real organization or person.

## Style

- Keep entries tight and practical — the most-used variations, not every flag.
- One technique per file. Split big topics into focused entries.
- Cite authoritative references (ATT&CK, official docs, vendor advisories).

Run `python tools/validate.py && python tools/build_index.py --check` before you
push; CI runs exactly that.
