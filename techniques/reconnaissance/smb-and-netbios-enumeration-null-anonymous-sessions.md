---
id: RECON-SMB-ENUM
title: "SMB and NetBIOS Enumeration (Null/Anonymous Sessions)"
category: reconnaissance
attack: ["T1046", "T1135", "T1087"]
platforms: ["network", "windows", "ad"]
tags: ["smb", "netbios", "null-session", "shares", "enumeration"]
tools: ["enum4linux-ng", "nmap", "smbclient", "rpcclient", "netexec"]
risk: medium
---
# SMB and NetBIOS Enumeration (Null/Anonymous Sessions)

> **ATT&CK:** T1046, T1135, T1087 · **Category:** Reconnaissance · **Platforms:** network, windows, ad · **OPSEC risk:** medium

## Overview

SMB/NetBIOS services (TCP 139/445) on Windows and Samba hosts frequently permit unauthenticated null or anonymous sessions that disclose shares, local/domain users and groups, the OS version, the password policy, and domain/workgroup details. This enumeration is a staple of internal network reconnaissance and feeds directly into share hunting, user-list building for password spraying, and Active Directory mapping. Modern Windows restricts anonymous access by default, but legacy hosts, Samba, and misconfigurations still expose it.

## Commands

```bash
# Run all simple enumeration (shares, users, groups, policy, OS) against the host via null/anonymous SMB and RPC.
enum4linux-ng -A <TARGET>
# NSE one-liner for OS, shares, users and signing/security posture; some scripts require anonymous access to return data.
nmap -p139,445 --script "smb-os-discovery,smb-enum-shares,smb-enum-users,smb-security-mode" <TARGET>
# List shares with no password (-N); a populated list indicates anonymous share enumeration is allowed.
smbclient -L //<TARGET>/ -N
# Open a null RPC session, then run 'enumdomusers', 'enumdomgroups', 'querydominfo' and 'getdompwinfo' to pull users, groups and password policy.
rpcclient -U "" -N <TARGET>
# netexec (successor to crackmapexec) with empty credentials to list accessible shares and read/write access across one or many hosts.
nxc smb <TARGET> -u '' -p '' --shares
```

## Detection & OPSEC

Active and well-logged on Windows targets. Anonymous logons and failed authentication appear as Security Event IDs 4624/4625 (logon type 3), share access as 5140, and EDR/AV commonly fingerprint enum4linux and netexec/crackmapexec behavior and tooling. Sweeping many hosts with netexec produces a clear fan-out pattern across 445 that NetFlow and SIEM correlate to one source. On hardened environments null sessions are disabled, so attempts generate access-denied events that themselves flag the activity. Scope tightly, prefer targeted hosts over broad sweeps, and expect detection.

## Remediation

Disable SMBv1 entirely and restrict anonymous access (RestrictAnonymous / RestrictAnonymousSAM, 'Network access: Do not allow anonymous enumeration of SAM accounts and shares'). Require and enforce SMB signing, disable NetBIOS over TCP/IP where unneeded, and remove unauthenticated/guest share access. Segment networks and block 139/445 between client subnets and from untrusted zones. Monitor for anonymous logons (4624 type 3 with ANONYMOUS LOGON), excessive 4625 failures, and share-enumeration bursts, and alert on known enumeration tooling patterns.

## References

- https://attack.mitre.org/techniques/T1135/
- https://book.hacktricks.xyz/network-services-pentesting/pentesting-smb
- https://www.netexec.wiki/

