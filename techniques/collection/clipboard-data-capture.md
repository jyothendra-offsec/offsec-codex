---
id: COL-CLIPBOARD-CAPTURE
title: "Clipboard Data Capture"
category: collection
attack: ["T1115"]
platforms: ["linux", "windows", "macos"]
tags: ["clipboard", "xclip", "get-clipboard", "meterpreter"]
tools: ["xclip", "xsel", "wl-clipboard", "pbpaste", "powershell", "metasploit"]
risk: low
---
# Clipboard Data Capture

> **ATT&CK:** T1115 · **Category:** Collection · **Platforms:** linux, windows, macos · **OPSEC risk:** low

## Overview

Clipboard capture reads whatever the user has copied, which is very often passwords pasted from a password manager, one-time 2FA codes, API keys, or snippets of sensitive documents. It is cheap, needs no special privileges in the user's session, and complements keylogging by catching data that is pasted rather than typed. A single read is nearly invisible; C2 frameworks can also monitor the clipboard continuously.

## Commands

```bash
# Read the current X11 clipboard contents on Linux.
xclip -selection clipboard -o
# Alternative Linux reader (-b = clipboard selection, -o = output).
xsel -b -o
# Read the clipboard on Wayland sessions (wl-clipboard package).
wl-paste
# macOS: dump the current clipboard to stdout.
pbpaste
# Windows: read clipboard text (also -Format Image / FileDropList for non-text content).
powershell -c "Get-Clipboard"
# Meterpreter: load extapi, grab the clipboard once, or start continuous monitoring (clipboard_monitor_dump to retrieve).
load extapi; clipboard_get_data; clipboard_monitor_start
```

## Detection & OPSEC

A one-shot clipboard read is very quiet: xclip/xsel/pbpaste/Get-Clipboard leave only process-creation/execve records and write nothing. It becomes noisy when weaponized for continuous monitoring: Meterpreter clipboard_monitor_start or a polling loop repeatedly calls the clipboard APIs (OpenClipboard/GetClipboardData) or registers a clipboard-format listener, which EDR can flag, and PowerShell Get-Clipboard is captured by script-block logging (Event ID 4104). On Linux the X11 clipboard is readable by any process in the session with no privilege, so there is little native telemetry beyond the running xclip/xsel process.

## Remediation

Enable PowerShell script-block logging and EDR heuristics for processes that register clipboard viewers/listeners or poll clipboard APIs. Train users and deploy password managers that auto-clear the clipboard after a timeout, and discourage manually copying secrets. Apply DLP to catch sensitive data (card numbers, keys) moving via the clipboard in RDP/Citrix sessions, and disable clipboard redirection on remote-desktop gateways where it is not required. On shared X11/VDI hosts, isolate sessions (e.g. Wayland or per-session displays) so one user's clipboard is not readable by others.

## References

- https://attack.mitre.org/techniques/T1115/
- https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.management/get-clipboard

