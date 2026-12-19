---
id: DISC-LOCAL-HOST-USER
title: "Local Host, User, Group & Privilege Discovery"
category: discovery
attack: ["T1033", "T1087.001", "T1069.001", "T1082"]
platforms: ["linux", "windows"]
tags: ["enumeration", "privesc", "whoami", "sudo"]
tools: ["whoami", "net", "sudo", "systeminfo"]
risk: low
---
# Local Host, User, Group & Privilege Discovery

> **ATT&CK:** T1033, T1087.001, T1069.001, T1082 · **Category:** Discovery · **Platforms:** linux, windows · **OPSEC risk:** low

## Overview

The first thing you do after landing a shell: figure out who you are, what privileges you hold, which local accounts and groups exist, and what OS/patch level you're on. It drives every privilege-escalation decision (token privileges, sudo rules, kernel/missing-patch exploits) and is almost always the opening move of any engagement.

## Commands

```bash
# Windows: current user SID, group memberships and token privileges — look for SeImpersonate/SeBackup/SeDebug.
whoami /all
# Windows: local account detail and who sits in the local Administrators group.
net user <USER> && net localgroup administrators
# Windows: OS build, domain, and installed hotfixes for missing-patch privesc triage (feed to wesng/Watson).
systeminfo
# Linux: current UID/GID and all supplementary group memberships (e.g. docker, lxd, sudo).
id; whoami; groups
# Linux: commands the current user may run via sudo — cross-reference against GTFOBins.
sudo -l
# Linux: enumerate local user accounts, home dirs and login shells.
getent passwd; cat /etc/passwd
# Linux: kernel version and distro for kernel-exploit selection.
uname -a; cat /etc/os-release
# Automated local enumeration covering all of the above plus credential hunting.
./linpeas.sh   # or  .\winPEASany.exe
```

## Detection & OPSEC

These are built-in, low-privilege primitives used constantly by legitimate administration, so each in isolation is low-signal. On Windows, local account/group enumeration via the SAMR interface raises Security event 4798 (a user's local group membership was enumerated) and 4799 (a security-enabled local group membership was enumerated); with process command-line auditing enabled, each invocation also raises event 4688 (and Sysmon Event ID 1) showing the full command line. AV/EDR routinely flag the LinPEAS/WinPEAS/Seatbelt binaries by name, hash and behaviour. The real tell is volume and sequence — whoami, net, systeminfo and sudo -l fired back-to-back by one process within seconds.

## Remediation

You cannot block these primitives without breaking administration, so lean on least privilege plus detection. Remove unnecessary local administrators and rotate/randomise local-admin passwords with Windows LAPS so a foothold yields no reusable local-admin credential. Tightly scope sudoers (no NOPASSWD on GTFOBins-capable binaries, no wildcards, no shell escapes). Enable command-line process auditing (4688) and Sysmon, and alert on rapid enumeration bursts and on PEAS/Seatbelt execution. Keep hosts patched to close the kernel and token-privilege paths this enumeration is hunting for.

## References

- https://attack.mitre.org/techniques/T1033/
- https://book.hacktricks.xyz/windows-hardening/windows-local-privilege-escalation
- https://book.hacktricks.xyz/linux-hardening/privilege-escalation

