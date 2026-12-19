<p align="center">
  <img src="assets/banner.png" alt="offsec-codex" width="100%">
</p>

<p align="center">
  <a href="https://github.com/jyothendra-offsec/offsec-codex/actions/workflows/ci.yml"><img src="https://github.com/jyothendra-offsec/offsec-codex/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <img src="https://img.shields.io/badge/techniques-167-e23c3c.svg" alt="techniques">
  <img src="https://img.shields.io/badge/ATT%26CK%20mapped-180%20IDs-0b7285.svg" alt="ATT&CK">
  <img src="https://img.shields.io/badge/PRs-welcome-success.svg" alt="PRs welcome">
  <img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="License: MIT">
</p>

# offsec-codex

**A structured, MITRE ATT&CK-mapped offensive security cheat sheet and field manual — for red team, penetration testing, VAPT and OSCP.**

Cheat-sheets are everywhere — and they're almost all the same unstructured wall
of Markdown you scroll and `Ctrl-F`. offsec-codex is different: it's a
**knowledge base built as data**. Every technique a red teamer, pentester or VAPT
engineer actually uses is **one validated, structured entry** — mapped to MITRE
ATT&CK, tagged by platform and tool, and — crucially — **paired with detection
and remediation**. It reads beautifully for humans *and* parses cleanly for
tools.

> **167 techniques** across **14 categories**, mapped to
> **180 MITRE ATT&CK IDs** — every one with copy-paste commands,
> OPSEC notes, and a fix. Browse the **[INDEX](INDEX.md)**.
>
> 🌐 **Live site:** https://jyothendra-offsec.github.io/offsec-codex/ — searchable; filter by ATT&CK / category / platform.

> ⚠️ **Authorized use only.** This documents publicly-known techniques for
> authorized testing, defense and training. Using them against systems you don't
> own or have explicit permission to test is illegal. See [SECURITY.md](SECURITY.md).

---

## Why this exists (and why it's not another awesome-list)

| | Awesome-* lists | HackTricks / wikis | Cheat-sheet repos | **offsec-codex** |
|---|:---:|:---:|:---:|:---:|
| Copy-paste commands | ✗ (links) | ✅ | ✅ | ✅ |
| **Structured / queryable data** | ✗ | ✗ | ✗ | ✅ |
| **MITRE ATT&CK mapping** | ~ | ~ | ✗ | ✅ (every entry) |
| **Detection + remediation on every entry** | ✗ | ~ | ✗ | ✅ |
| **CI-validated contributions** | ✗ | ✗ | ✗ | ✅ |
| Auto-generated index + coverage | ✗ | ✗ | ✗ | ✅ |

The point isn't "more commands." It's **consistency, correctness, and
structure**: one schema, enforced by CI, so the 500th contributed technique is as
clean and trustworthy as the first — and so the whole corpus can power tooling
(search, training, coverage mapping), not just human eyeballs.

---

## Browse / search

Because every entry is data, you can **query** it:

```bash
python tools/search.py kerberoast          # free-text
python tools/search.py --attack T1003       # by ATT&CK technique
python tools/search.py --category cloud      # by category
python tools/search.py --tag smb             # by tag
python tools/search.py --platform windows    # by platform
```

Or just read the **[INDEX.md](INDEX.md)** — grouped by category, with ATT&CK IDs,
platforms and OPSEC risk at a glance.

---

## What an entry looks like

Every technique follows the exact same shape (enforced by `tools/validate.py`):

````markdown
---
id: AD-KERBEROASTING
title: "Kerberoasting"
category: active-directory
attack: ["T1558.003"]
platforms: ["windows", "linux", "ad"]
tags: ["kerberos", "spn", "kerberoast", "hashcat"]
tools: ["impacket", "rubeus", "hashcat", "netexec"]
risk: medium
---
# Kerberoasting

> **ATT&CK:** T1558.003 · **Category:** Active Directory · **Platforms:** windows, linux, ad · **OPSEC risk:** medium

## Overview

Any authenticated domain user can request a Kerberos service ticket (TGS) for any account that has a Service Principal Name (SPN). Part of that ticket is encrypted with the service account's password-derived key, so the ticket can be cracked offline to recover the plaintext password. It is a staple privilege-escalation move because service accounts are often over-privileged and have weak, rarely rotated passwords. RC4 (etype 0x17) tickets crack far faster than AES, so attackers frequently downgrade.

## Commands

```bash
# Impacket: enumerate SPN accounts and request all crackable TGS hashes.
GetUserSPNs.py <DOMAIN>/<USER>:'<PASSWORD>' -dc-ip <DC_IP> -request -outputfile hashes.kerberoast
# Roast a single targeted service account instead of everything (quieter).
GetUserSPNs.py <DOMAIN>/<USER>:'<PASSWORD>' -dc-ip <DC_IP> -request-user <TARGET_USER>
# Windows in-memory roast of all SPN accounts; /nowrap gives clean hashcat lines.
Rubeus.exe kerberoast /outfile:hashes.kerberoast /nowrap
# Roast only accounts that still allow RC4 while avoiding touching AES-only ones (reduced noise).
Rubeus.exe kerberoast /user:<TARGET_USER> /rc4opsec /tgtdeleg
# Trigger Kerberoasting through NetExec.
netexec ldap <DC_IP> -u <USER> -p '<PASSWORD>' --kerberoasting kerb.out
# Offline crack of $krb5tgs$23$ (RC4) hashes; use -m 19700 for AES-256 (etype 18).
hashcat -m 13100 -a 0 hashes.kerberoast <WORDLIST> -r rules/best64.rule
```

## Detection & OPSEC

Every roast produces a DC Kerberos service-ticket event 4769 (TGS-REQ). The high-signal indicators are Ticket Encryption Type 0x17 (RC4) in the 4769 record, plus an unusual spike of 4769 events for many distinct service names from one source account/host in a short window. A single user requesting tickets for dozens of SPNs, especially with RC4 when the domain otherwise uses AES, is a classic detection. Targeting one SPN at a time and requesting only accounts that already permit RC4 reduces the anomaly. Cracking itself is entirely offline and invisible to the domain.

## Remediation

Use group Managed Service Accounts (gMSA/dMSA) or machine accounts with 120-character auto-rotated passwords for services; for human-managed service accounts enforce long (25+ char) random passphrases and regular rotation. Disable RC4 for Kerberos (set msDS-SupportedEncryptionTypes to AES-only / configure via GPO 'Network security: Configure encryption types allowed for Kerberos') so tickets are AES-encrypted and far harder to crack. Remove unnecessary SPNs and never make service accounts members of privileged groups. Alert on 4769 with encryption type 0x17 and on a single principal requesting tickets for an abnormal number of SPNs; deploy a Kerberoast honeypot account (fake SPN, long password, Defender for Identity flag).

## References

- https://attack.mitre.org/techniques/T1558/003/
- https://www.thehacker.recipes/ad/movement/kerberos/kerberoast
- https://book.hacktricks.xyz/windows-hardening/active-directory-methodology/kerberoast
````

`Detection & OPSEC` and `Remediation` are **required** — a technique without
defensive guidance doesn't get merged. That's what makes this useful to blue
teams and detection engineers too, not just operators.

---

## Categories

Organized along the engagement lifecycle / MITRE ATT&CK tactics, plus the domain
buckets every engagement needs:

`reconnaissance` · `initial-access` · `execution` · `persistence` ·
`privilege-escalation` · `credential-access` · `discovery` · `lateral-movement` ·
`tunneling-pivoting` · `collection` · `command-and-control` ·
`web-application` (VAPT) · `active-directory` · `cloud`

---

## Contributing — it's genuinely easy

Every entry is one file, and CI tells you if the format is off. Three steps:

```bash
python tools/new_entry.py credential-access "Kerberoasting"   # scaffold
# ...fill in the fields...
python tools/validate.py && python tools/build_index.py        # check + index
```

Then open a PR. See **[CONTRIBUTING.md](CONTRIBUTING.md)** for the field rules and
scope. Good first contributions: add a technique you use, fix a command, or
strengthen a remediation.

---

## Repository layout

```
offsec-codex/
├── techniques/<category>/<slug>.md   # the corpus — structured entries
├── tools/
│   ├── codex.py          # schema + parser + renderer (single source of truth)
│   ├── validate.py       # CI schema validation
│   ├── build_index.py    # generates INDEX.md + ATT&CK coverage
│   ├── search.py         # query the corpus
│   └── new_entry.py      # scaffold a new entry
├── INDEX.md              # auto-generated navigation
├── TEMPLATE.md           # entry template
└── .github/              # CI, issue + PR templates
```

## License

[MIT](LICENSE) © jyothendra-offsec. Content is documented, publicly-known
methodology, provided for authorized testing and defense.
