---
id: DISC-SECSW-EDR
title: "Security Software, EDR & Antivirus Discovery"
category: discovery
attack: ["T1518.001"]
platforms: ["windows", "linux", "macos"]
tags: ["edr", "antivirus", "security-software", "defender"]
tools: ["tasklist", "wmic", "seatbelt", "ps"]
risk: low
---
# Security Software, EDR & Antivirus Discovery

> **ATT&CK:** T1518.001 · **Category:** Discovery · **Platforms:** windows, linux, macos · **OPSEC risk:** low

## Overview

Early on a host, identify which endpoint security products (AV, EDR, HIDS, logging agents) are present so you can estimate how closely you are watched and choose quieter follow-on techniques. Defenders are recognised by their processes, services, drivers, installed paths and registry keys - MsMpEng.exe (Defender), CSFalconService.exe (CrowdStrike), SentinelAgent.exe (SentinelOne), xagt.exe (Trellix/FireEye), wdavdaemon/mdatp (Defender for Endpoint on Linux). This is standard situational awareness on authorized engagements; it reads product inventory and does not disable or tamper with any control.

## Commands

```bash
# Match running processes/services against known EDR and AV binary names on Windows.
tasklist /svc | findstr /i "MsMpEng CSFalcon SentinelAgent xagt CylanceSvc cb ekrn"
# List AV products registered with the Windows Security Center, including real-time status.
wmic /namespace:\\root\SecurityCenter2 path AntiVirusProduct get displayName,productState
# Microsoft Defender configuration and real-time protection status when Defender is the product.
powershell -c "Get-MpComputerStatus"
# GhostPack Seatbelt enumerates registered AV products and the running process list in one pass.
Seatbelt.exe AntiVirus Processes
# Linux: spot EDR/HIDS and logging agents in the process table.
ps -ef | grep -iE 'falcon|cbagent|cbdaemon|sentinel|mdatp|wdavdaemon|osqueryd|auditd|sysmon'
# Linux: running security services plus vendor install directories under /opt (e.g. /opt/CrowdStrike).
systemctl list-units --type=service --state=running | grep -iE 'falcon|sentinel|mdatp|auditd'; ls /opt 2>/dev/null
# macOS: security agents plus loaded Endpoint Security system extensions.
ps -ax | grep -iE 'falcon|sentinel|CbDefense|wdav'; systemextensionsctl list
```

## Detection & OPSEC

Listing processes and querying the SecurityCenter2 WMI namespace are extremely common, low-signal operations, but mature EDRs specifically tag enumeration of their own processes, services, drivers and registry keys as a reconnaissance indicator and a precursor to tampering. WMI queries leave WMI-Activity events (5857-5861) and Sysmon telemetry; Get-MpComputerStatus and sc/reg queries against Defender keys are higher-signal. Seatbelt loads a .NET assembly and triggers AMSI/CLR and Sysmon 7 events. Remote enumeration via netexec -x spawns a visible child process and generates 4688 / Sysmon 1 on the target. Prefer reading already-available process lists over repeatedly probing security-product internals.

## Remediation

Enable Microsoft Defender Tamper Protection and Attack Surface Reduction rules, and the equivalent anti-tamper/self-protection on third-party EDR, so disabling or uninstalling the agent requires a signed administrative workflow. Restrict and audit WMI and registry read access to security namespaces/keys, enable PowerShell script-block and module logging plus AMSI, and configure the EDR to detect and report reconnaissance of its own components. Build detections that fire when a non-administrative or newly spawned process enumerates the known security-product process/service/driver name lists, and forward 4688/Sysmon process-creation events for correlation.

## References

- https://attack.mitre.org/techniques/T1518/001/
- https://github.com/GhostPack/Seatbelt
- https://learn.microsoft.com/en-us/defender-endpoint/prevent-changes-to-security-settings-with-tamper-protection

