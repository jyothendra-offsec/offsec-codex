---
id: LM-RDP
title: "Remote Desktop Protocol (RDP)"
category: lateral-movement
attack: ["T1021.001"]
platforms: ["windows", "ad"]
tags: ["rdp", "3389", "xfreerdp", "restricted-admin", "interactive"]
tools: ["xfreerdp", "rdesktop", "netexec", "mstsc"]
risk: high
---
# Remote Desktop Protocol (RDP)

> **ATT&CK:** T1021.001 · **Category:** Lateral Movement · **Platforms:** windows, ad · **OPSEC risk:** high

## Overview

RDP (TCP 3389) provides a full interactive graphical session on a target host. On engagements you use it when you have valid credentials and need a GUI (e.g. to drive an application, access a jump server, or operate as a specific user), or to validate credentials at scale. With Restricted Admin mode enabled on the target, RDP also supports Pass-the-Hash via xfreerdp /pth. It is reliable but highly visible — an interactive logon that a watching user or SOC will notice.

## Commands

```bash
# Connect with a password (add /cert:ignore in labs to skip cert prompts).
xfreerdp /u:<USER> /d:<DOMAIN> /p:'<PASSWORD>' /v:<TARGET>
# Pass-the-Hash over RDP; requires Restricted Admin mode enabled on the target.
xfreerdp /u:<USER> /d:<DOMAIN> /pth:<HASH> /v:<TARGET>
# Validate RDP credentials across hosts without opening a GUI (NetExec).
netexec rdp <TARGET> -u <USER> -p '<PASSWORD>'
# Alternative Linux RDP client.
rdesktop -u <USER> -p '<PASSWORD>' -d <DOMAIN> <TARGET>
# On a target where you already have admin, enable Restricted Admin mode (value 0 = enabled) to allow subsequent PtH-over-RDP (noisy — this is a persistent config change defenders can audit).
reg add "HKLM\System\CurrentControlSet\Control\Lsa" /v DisableRestrictedAdmin /t REG_DWORD /d 0 /f
```

## Detection & OPSEC

Highly detectable. The hallmark is Event 4624 logon type 10 (RemoteInteractive), plus 4778/4779 (session reconnected/disconnected). Terminal Services channels give rich detail: Microsoft-Windows-TerminalServices-LocalSessionManager/Operational events 21 (logon), 22 (shell start), 24 (disconnect), 25 (reconnect), and TerminalServices-RemoteConnectionManager/Operational 1149 (authentication succeeded, with source IP/user). The DisableRestrictedAdmin registry change is itself auditable via registry-modification monitoring (4657). Network sensors see 3389 traffic. An interactive session is also visible to anyone at the console and leaves user-profile/registry artifacts. Pivoting RDP from workstation to workstation, or type-10 logons for service/admin accounts, stand out strongly.

## Remediation

Require Network Level Authentication (NLA) and expose RDP only through an RD Gateway / jump host with MFA; block direct 3389 from the general network via firewall and segmentation. Enforce account lockout and strong passwords to resist brute force. Restrict who may log on via Remote Desktop (and use 'Deny log on through Remote Desktop Services' for Tier-0 accounts). Leave Restricted Admin mode disabled unless specifically needed, since it enables PtH-over-RDP, and alert on changes to the DisableRestrictedAdmin value. Monitor 4624-type-10, 1149, and LocalSessionManager 21/22/25, alerting on logons from unexpected source IPs or lateral workstation-to-workstation RDP.

## References

- https://attack.mitre.org/techniques/T1021/001/
- https://book.hacktricks.xyz/windows-hardening/lateral-movement/rdpexec
- https://github.com/FreeRDP/FreeRDP

