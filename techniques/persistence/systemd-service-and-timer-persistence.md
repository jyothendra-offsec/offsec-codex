---
id: PERS-SYSTEMD
title: "systemd Service and Timer Persistence"
category: persistence
attack: ["T1543.002", "T1053.006"]
platforms: ["linux"]
tags: ["systemd", "systemctl", "timer", "service", "linux"]
tools: ["systemd", "systemctl", "loginctl"]
risk: medium
---
# systemd Service and Timer Persistence

> **ATT&CK:** T1543.002, T1053.006 · **Category:** Persistence · **Platforms:** linux · **OPSEC risk:** medium

## Overview

Creates a systemd service unit (optionally paired with a timer) so a payload starts at boot, restarts on failure, or fires on a schedule — a more resilient, modern alternative to cron on systemd-based distros. Operators use it for self-healing persistence (Restart=always) and, via user units plus lingering, to persist without root and without an interactive login. Timers replace cron for interval/boot-based execution with better logging and dependency handling.

## Commands

```bash
# Write a root service unit with auto-restart for self-healing persistence.
printf '[Unit]\nDescription=<DESC>\n[Service]\nType=simple\nExecStart=<COMMAND>\nRestart=always\n[Install]\nWantedBy=multi-user.target\n' > /etc/systemd/system/<NAME>.service
# Reload units, enable at boot (creates a .wants symlink) and start immediately.
systemctl daemon-reload && systemctl enable --now <NAME>.service
# Unprivileged user-level service; enable-linger keeps it running without an active login.
mkdir -p ~/.config/systemd/user && printf '[Service]\nExecStart=<COMMAND>\n[Install]\nWantedBy=default.target\n' > ~/.config/systemd/user/<NAME>.service && systemctl --user enable --now <NAME>.service && loginctl enable-linger <USER>
# Timer paired with a same-named <NAME>.service to run the payload every 5 minutes (cron-style).
printf '[Unit]\nDescription=<DESC>\n[Timer]\nOnBootSec=1min\nOnUnitActiveSec=5min\n[Install]\nWantedBy=timers.target\n' > /etc/systemd/system/<NAME>.timer && systemctl enable --now <NAME>.timer
# Enumerate/verify timers and enabled services.
systemctl list-timers --all && systemctl list-unit-files --type=service --state=enabled
```

## Detection & OPSEC

New unit files in /etc/systemd/system, /usr/lib/systemd/system, ~/.config/systemd/user and the *.wants/ symlink directories are prime FIM/auditd/osquery targets; systemctl enable also leaves a symlink trail. The journal (journalctl) records 'Started <unit>', start/stop and crash-restart events, and systemd (PID 1) appearing as the parent of a shell/interpreter is anomalous parentage that EDR flags. User lingering creates /var/lib/systemd/linger/<user>, a distinctive artifact. Auditing execve of systemctl/daemon-reload catches the setup. Moderately noisy: the mechanism is legitimate and common, so the giveaways are the suspicious ExecStart, unusual unit names/paths, and PID 1 spawning interactive tooling.

## Remediation

Apply FIM + auditd watch rules on all systemd unit directories (/etc/systemd/system, /usr/lib/systemd/system, ~/.config/systemd/user) and their .wants/ subdirs; alert on new units and on daemon-reload/enable activity. Baseline enabled services and timers (osquery systemd tables) and alert on units whose ExecStart references shells, interpreters, world-writable or /tmp paths. Restrict write access to unit directories to root, disable user lingering where not required, and run legitimate services under systemd sandboxing (ProtectSystem, NoNewPrivileges, User=). Ship journald to a SIEM and alert on PID 1 spawning interactive shells.

## References

- https://attack.mitre.org/techniques/T1543/002/
- https://attack.mitre.org/techniques/T1053/006/
- https://www.freedesktop.org/software/systemd/man/systemd.timer.html

