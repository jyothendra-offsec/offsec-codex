---
id: DISC-SMB-SHARES
title: "SMB Share Enumeration"
category: discovery
attack: ["T1135"]
platforms: ["windows", "network", "ad"]
tags: ["smb", "smbclient", "netexec", "smbmap"]
tools: ["netexec", "smbclient", "smbmap", "enum4linux-ng"]
risk: medium
---
# SMB Share Enumeration

> **ATT&CK:** T1135 · **Category:** Discovery · **Platforms:** windows, network, ad · **OPSEC risk:** medium

## Overview

Enumerating SMB shares reveals file servers, misconfigured permissions and, very often, credentials or sensitive data left in readable shares (scripts, backups, config, GPP). It is a staple of internal engagements because over-permissioned shares are everywhere. Check anonymous/null access first, then enumerate with valid creds and look for write access.

## Commands

```bash
# List shares over a null/anonymous session (no credentials).
smbclient -L //<TARGET>/ -N
# Authenticated share list with per-share READ/WRITE permissions.
nxc smb <TARGET> -u <USER> -p '<PASS>' --shares
# Sweep a whole subnet for shares readable by one credential.
nxc smb <SUBNET>/24 -u <USER> -p '<PASS>' --shares
# Recursively list share contents and effective permissions.
smbmap -H <TARGET> -u <USER> -p '<PASS>' -R
# Full SMB/RPC enumeration: users, groups, shares, password policy, OS.
enum4linux-ng -A <TARGET>
# Enumerate server info and all shares over MS-RPC.
rpcclient -U '' -N <TARGET> -c 'srvinfo;netshareenumall'
# Explicitly test for anonymous/guest share access.
nxc smb <TARGET> -u '' -p '' --shares
# Spider accessible shares and index interesting files for later review.
nxc smb <TARGET> -u <USER> -p '<PASS>' -M spider_plus
```

## Detection & OPSEC

Share enumeration generates SMB traffic to TCP/445 and, with object-access auditing enabled, Windows Security events 5140 (a network share object was accessed) and 5145 (detailed file-share access check), plus 5142/5143/5144 for share changes. Each authenticated attempt produces logon events 4624/4625 (logon type 3); a subnet sweep with one credential yields a burst of type-3 logons across many hosts — a strong enumeration/password-spray indicator. enum4linux-ng, smbmap and netexec are loud, hitting SMB, SRVSVC, LSARPC and SAMR in sequence, and null-session probing against modern hosts frequently logs 4625 failures.

## Remediation

Disable SMBv1 entirely. Block anonymous/null enumeration (RestrictAnonymous=1, RestrictAnonymousSAM=1, RestrictNullSessAccess=1) and remove the 'Access this computer from the network' right where it isn't needed. Audit and tighten share ACLs — remove Everyone/Authenticated-Users entries and apply least privilege — and disable the Guest account. Require and enforce SMB signing. Enable detailed file-share auditing (5140/5145) and alert when one account touches shares on many hosts in a short window. Segment so workstations cannot reach each other on 445.

## References

- https://attack.mitre.org/techniques/T1135/
- https://www.netexec.wiki/
- https://book.hacktricks.xyz/network-services-pentesting/pentesting-smb

