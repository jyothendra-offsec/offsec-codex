---
id: PERS-WINDOWS-AUTORUN
title: "Windows Run Keys and Scheduled Tasks"
category: persistence
attack: ["T1547.001", "T1053.005"]
platforms: ["windows"]
tags: ["registry", "run-keys", "scheduled-task", "windows", "autostart"]
tools: ["reg", "schtasks", "powershell"]
risk: high
---
# Windows Run Keys and Scheduled Tasks

> **ATT&CK:** T1547.001, T1053.005 · **Category:** Persistence · **Platforms:** windows · **OPSEC risk:** high

## Overview

The two bread-and-butter Windows local persistence primitives: registry Run/RunOnce keys and the Startup folder (execute at logon) and Scheduled Tasks (execute at logon, boot, on a schedule, or as SYSTEM). HKCU/per-user variants need no admin; HKLM and SYSTEM-level tasks need elevation. Operators reach for these constantly because they are simple, reliable, and script-friendly for maintaining access during red-team and VAPT work.

## Commands

```bash
# Per-user Run key, executes at that user's logon; no admin required.
reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v <NAME> /t REG_SZ /d "<PAYLOAD_PATH>" /f
# Machine-wide Run key (requires admin), runs for any logon.
reg add "HKLM\Software\Microsoft\Windows\CurrentVersion\Run" /v <NAME> /t REG_SZ /d "<PAYLOAD_PATH>" /f
# PowerShell equivalent for the Run key.
New-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -Name <NAME> -Value '<PAYLOAD_PATH>' -PropertyType String -Force
# Scheduled task at logon with highest available privileges.
schtasks /create /tn "<NAME>" /tr "<PAYLOAD_PATH>" /sc onlogon /rl highest /f
# Recurring task every 5 minutes running as SYSTEM (requires admin; /ru SYSTEM needs no password).
schtasks /create /tn "<NAME>" /tr "<COMMAND>" /sc minute /mo 5 /ru SYSTEM /f
# PowerShell task triggered at boot as SYSTEM.
Register-ScheduledTask -TaskName <NAME> -Action (New-ScheduledTaskAction -Execute '<PAYLOAD_PATH>') -Trigger (New-ScheduledTaskTrigger -AtStartup) -RunLevel Highest -User SYSTEM
# Verify the created task and its configured action/principal.
schtasks /query /tn "<NAME>" /v /fo list
```

## Detection & OPSEC

These are among the most-hunted Windows locations. Run-key writes raise Sysmon Event ID 13 (RegistryValue Set) and are enumerated by Autoruns and every EDR; HKLM requires admin and is baselined aggressively. Scheduled Task creation logs Security Event ID 4698 (and 4700/4701/4702 for enable/disable/update), plus Microsoft-Windows-TaskScheduler/Operational events 106 (registered) and 200/201 (action started/completed); the task is also written as XML under C:\Windows\System32\Tasks\. schtasks.exe/reg.exe execution and their command lines appear in Security 4688 and Sysmon Event ID 1, and the scheduler host (svchost/taskeng) spawning powershell/cmd/LOLBins is a classic detection. Noisy and high-signal — expect rapid alerting if command-line and registry auditing are on.

## Remediation

Baseline Run/RunOnce keys and Startup folders with Autoruns and Sysmon (Event ID 13) and alert on additions. Enable 'Audit Other Object Access Events' to capture task events and monitor Security 4698/4700-4702 plus the TaskScheduler/Operational log; FIM C:\Windows\System32\Tasks and the Startup folders. Enforce least privilege so standard users cannot create SYSTEM tasks or write HKLM, and apply WDAC/AppLocker application allowlisting to block unauthorized payloads regardless of launch point. Turn on command-line process auditing (4688) and PowerShell Script Block Logging, and alert on scheduler-host processes spawning interpreters or referencing user-writable paths. Deploy EDR with autostart telemetry.

## References

- https://attack.mitre.org/techniques/T1547/001/
- https://attack.mitre.org/techniques/T1053/005/
- https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/schtasks

