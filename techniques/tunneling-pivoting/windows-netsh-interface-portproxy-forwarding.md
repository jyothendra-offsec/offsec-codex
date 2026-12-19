---
id: PIV-NETSH-PORTPROXY
title: "Windows netsh interface portproxy Forwarding"
category: tunneling-pivoting
attack: ["T1090.001", "T1572"]
platforms: ["windows"]
tags: ["netsh", "portproxy", "lolbin", "windows"]
tools: ["netsh"]
risk: medium
---
# Windows netsh interface portproxy Forwarding

> **ATT&CK:** T1090.001, T1572 · **Category:** Tunneling & Pivoting · **Platforms:** windows · **OPSEC risk:** medium

## Overview

netsh interface portproxy is a built-in Windows living-off-the-land capability (backed by the IP Helper service) that forwards a local listening port to an arbitrary address/port the host can reach. On a compromised dual-homed Windows box with admin rights, it pivots attacker traffic into a segment reachable only through that host, with no uploaded tooling. It is handy for exposing an internal RDP/SMB service, or relaying inbound connections, using only native tooling that won't be AV-flagged as a binary.

## Commands

```bash
# Forward LPORT on the pivot to internal TARGET:RPORT (requires administrator).
netsh interface portproxy add v4tov4 listenaddress=0.0.0.0 listenport=<LPORT> connectaddress=<TARGET> connectport=<RPORT>
# Open the host firewall so external hosts can actually reach the new listener.
netsh advfirewall firewall add rule name="<RULE>" dir=in action=allow protocol=TCP localport=<LPORT>
# List active portproxy rules - also exactly how a defender enumerates them.
netsh interface portproxy show all
# portproxy depends on the IP Helper service (iphlpsvc); confirm it is running or the forward is silently inert.
sc query iphlpsvc
# Remove the rule during cleanup (and delete any firewall rule you added).
netsh interface portproxy delete v4tov4 listenaddress=0.0.0.0 listenport=<LPORT>
```

## Detection & OPSEC

portproxy rules persist in the registry at HKLM\SYSTEM\CurrentControlSet\Services\PortProxy\v4tov4\tcp, so they survive reboots and are trivially enumerable by defenders and IR. Execution generates a process-creation event for netsh.exe with 'portproxy' in the command line (Security 4688 / Sysmon Event ID 1), and the firewall rule add raises Windows Filtering Platform events (e.g. 5156/2004). The new listener appears in netstat owned by svchost (iphlpsvc), and forwarded connections appear to originate from the pivot, giving a one-host-to-many pattern. netsh itself is a signed LOLBin so the binary isn't flagged - the command line and the persistent registry artifact are the tells.

## Remediation

Monitor process creation for netsh.exe with 'interface portproxy'/'portproxy add' arguments (Sysmon 1 / Security 4688 with command-line logging enabled) and audit the HKLM\...\Services\PortProxy registry key for unexpected entries. Restrict local administrator rights, since portproxy requires elevation, and apply host-based firewall ingress/egress rules plus microsegmentation to limit a pivot's reach. Disable the IP Helper service (iphlpsvc) where it isn't needed, alert on unexpected listening ports on servers, and add EDR behavioral rules for netsh network-configuration changes.

## References

- https://attack.mitre.org/techniques/T1090/001/
- https://learn.microsoft.com/en-us/windows-server/networking/technologies/netsh/netsh-contexts
- https://book.hacktricks.xyz/generic-methodologies-and-resources/tunneling-and-port-forwarding

