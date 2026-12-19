<!-- Copy this into techniques/<category>/<slug>.md, or run:
     python tools/new_entry.py <category> "<Title>"  -->
---
id: PREFIX-SLUG
title: "Technique Name"
category: credential-access
attack: ["T1003"]
platforms: ["windows"]
tags: ["lsass", "dumping"]
tools: ["mimikatz", "procdump"]
risk: medium
---
# Technique Name

> **ATT&CK:** T1003 · **Category:** Credential Access · **Platforms:** windows · **OPSEC risk:** medium

## Overview

What the technique is, and when you'd reach for it on an engagement.

## Commands

```bash
# what this does
tool --flag <TARGET>
```

## Detection & OPSEC

What telemetry it produces (log sources, event IDs), how noisy it is, how to
reduce footprint on an authorized engagement.

## Remediation

Concrete defensive guidance: configuration, hardening, and monitoring. Required.

## References

- https://attack.mitre.org/techniques/T1003/
