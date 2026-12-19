---
id: DISC-PROC-SVC
title: "Running Process & Service Discovery"
category: discovery
attack: ["T1057", "T1007"]
platforms: ["linux", "windows"]
tags: ["process", "service", "tasklist", "ps"]
tools: ["ps", "tasklist", "sc", "systemctl"]
risk: low
---
# Running Process & Service Discovery

> **ATT&CK:** T1057, T1007 · **Category:** Discovery · **Platforms:** linux, windows · **OPSEC risk:** low

## Overview

Listing running processes and services tells you what's installed and defending the host (AV/EDR), what's listening locally, which secrets may be exposed on command lines, and which services run as privileged accounts you might abuse. It's quick, built-in situational awareness run on nearly every host you touch.

## Commands

```bash
# Linux: every process with full command lines — secrets and tokens are often passed as args.
ps auxww
# Linux: process tree showing parent/child relationships.
ps -ef --forest
# Linux: active systemd services (and their units for misconfig review).
systemctl list-units --type=service --state=running
# Linux: listening TCP/UDP sockets mapped to owning processes — the local service inventory.
ss -tulpn
# Windows: processes with user context and window titles.
tasklist /v /fo list
# Windows: services hosted in each process — spot AV/EDR agents and LSASS.
tasklist /svc
# Windows: list all services and their state (note the required spaces after '=').
sc query type= service state= all
# PowerShell: running processes and services in one pass.
Get-Process; Get-Service | Where-Object Status -eq 'Running'
```

## Detection & OPSEC

Process and service enumeration uses native tooling and is near-ubiquitous in normal operation, so it is low-signal on its own. With command-line auditing (4688) / Sysmon Event ID 1, tasklist, sc and Get-Service invocations are visible. The notable red-team tell is enumeration specifically aimed at security products (e.g. tasklist /svc or Get-Service filtered for AV/EDR service names), which some EDRs flag as defence-evasion reconnaissance. On Linux there is no default audit of ps unless auditd has execve watch rules in place.

## Remediation

There is little to prevent here since these are legitimate primitives, so prioritise detection and secret hygiene. Use EDR/behavioural analytics to spot recon sequences and queries targeting security-tool names; enable 4688 command-line logging on Windows and auditd execve rules on Linux. Run services under least-privilege (preferably virtual/managed) accounts and never pass secrets on command lines — they are world-readable via ps/tasklist. Enable EDR tamper protection and, where supported, obscure agent service names.

## References

- https://attack.mitre.org/techniques/T1057/
- https://attack.mitre.org/techniques/T1007/

