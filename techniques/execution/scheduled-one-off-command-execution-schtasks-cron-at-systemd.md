---
id: EXE-SCHEDULED-COMMAND
title: "Scheduled & One-Off Command Execution (schtasks / cron / at / systemd)"
category: execution
attack: ["T1053", "T1053.005", "T1053.003", "T1053.002", "T1053.006"]
platforms: ["windows", "linux"]
tags: ["schtasks", "cron", "at", "systemd", "task-scheduler"]
tools: ["schtasks", "crontab", "at", "systemd-run"]
risk: medium
---
# Scheduled & One-Off Command Execution (schtasks / cron / at / systemd)

> **ATT&CK:** T1053, T1053.005, T1053.003, T1053.002, T1053.006 · **Category:** Execution · **Platforms:** windows, linux · **OPSEC risk:** medium

## Overview

Task schedulers run a command at a set time, on an event (logon/boot), or immediately under a chosen account. On engagements they serve two purposes: executing code in a different user/SYSTEM context and surviving reboots. They are a first-choice primitive for privilege context changes and lightweight persistence because the scheduling services are built in and trusted.

## Commands

```bash
# Create a Windows task that runs as SYSTEM at any user logon.
schtasks /create /tn "<TASKNAME>" /tr "C:\Windows\Temp\<PAYLOAD>.exe" /sc onlogon /ru SYSTEM /f
# Register a one-off task and trigger it immediately with /run.
schtasks /create /tn "<TASKNAME>" /tr "powershell -nop -w hidden -c <CMD>" /sc once /st 00:00 /sd 01/01/2030 /f & schtasks /run /tn "<TASKNAME>"
# Clean up the task after use to reduce footprint.
schtasks /delete /tn "<TASKNAME>" /f
# Add a per-user cron job (runs every minute) on Linux.
(crontab -l 2>/dev/null; echo "* * * * * /tmp/<PAYLOAD>.sh") | crontab -
# One-shot scheduled execution via the atd service.
echo "/tmp/<PAYLOAD>.sh" | at now + 1 minute
# Create a transient systemd timer that fires once after 60s (modern cron alternative, T1053.006).
systemd-run --on-active=60 --unit=<UNITNAME> /tmp/<PAYLOAD>.sh
```

## Detection & OPSEC

Medium-signal and well-logged. On Windows, task creation raises Security Event ID 4698 (and 4702 on update), with full detail in Microsoft-Windows-TaskScheduler/Operational; Sysmon EID 1 captures schtasks.exe/svchost launching the action, and tasks persist as files under C:\Windows\System32\Tasks and registry keys. On Linux, cron writes to /var/log/syslog or /var/log/cron and auditd can watch /etc/cron*, /var/spool/cron, and at/atd spool directories; systemd-run leaves transient units visible in `systemctl list-timers`. A task running as SYSTEM or pointing at a Temp/world-writable path is a strong indicator.

## Remediation

Enable auditing of task creation (4698/4702) and forward TaskScheduler/Operational logs; alert on tasks whose action is a shell, encoded PowerShell, or a binary in a Temp/writable directory, and on tasks configured to run as SYSTEM. Restrict who may create scheduled tasks via GPO/user rights. On Linux, apply auditd watch rules to cron and at spool directories, enforce cron.allow/at.allow allowlists, and apply file-integrity monitoring to /etc/crontab and /etc/cron.d. Baseline scheduled tasks/timers (including `systemctl list-timers`) and investigate deviations. Enforce least privilege so standard users cannot schedule SYSTEM/root tasks.

## References

- https://attack.mitre.org/techniques/T1053/
- https://attack.mitre.org/techniques/T1053/005/
- https://attack.mitre.org/techniques/T1053/003/
- https://attack.mitre.org/techniques/T1053/006/

