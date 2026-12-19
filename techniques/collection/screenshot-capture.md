---
id: COL-SCREEN-CAPTURE
title: "Screenshot Capture"
category: collection
attack: ["T1113"]
platforms: ["linux", "windows", "macos"]
tags: ["screenshot", "scrot", "meterpreter", "nircmd"]
tools: ["scrot", "imagemagick", "nircmd", "powershell", "metasploit"]
risk: low
---
# Screenshot Capture

> **ATT&CK:** T1113 · **Category:** Collection · **Platforms:** linux, windows, macos · **OPSEC risk:** low

## Overview

Screen capture grabs the contents of the victim's display to collect sensitive data that never lands in a greppable file: documents open on screen, chat windows, MFA prompts and internal dashboards. On an engagement it is used to prove impact and to harvest data from GUI applications. It is available natively (scrot/import/xwd on Linux X11, screencapture on macOS, PowerShell/NirCmd on Windows) and as a built-in command in C2 frameworks such as Meterpreter and Cobalt Strike.

## Commands

```bash
# Single full-screen capture on Linux X11 (requires the scrot package).
scrot /tmp/.cache_01.png
# ImageMagick grab of the entire X root window; no scrot needed.
import -window root /tmp/screen.png
# macOS silent capture (-x suppresses the shutter sound); requires Screen Recording TCC permission.
screencapture -x /tmp/screen.png
# NirCmd one-shot screenshot on Windows without any GUI.
nircmd.exe savescreenshot "C:\Windows\Temp\s.png"
# Native PowerShell capture using System.Drawing, no external binary dropped.
Add-Type -AssemblyName System.Windows.Forms,System.Drawing; $b=New-Object Drawing.Bitmap([Windows.Forms.SystemInformation]::VirtualScreen.Width,[Windows.Forms.SystemInformation]::VirtualScreen.Height); [Drawing.Graphics]::FromImage($b).CopyFromScreen(0,0,0,0,$b.Size); $b.Save("$env:TEMP\s.png")
# Meterpreter built-in that captures the session host's active desktop in-memory (use screenshare for a live view).
screenshot
# Fallback X11 capture with xwd piped through ImageMagick convert.
xwd -root -out /tmp/s.xwd && convert /tmp/s.xwd /tmp/s.png
```

## Detection & OPSEC

A single screenshot is one of the quietest collection actions, especially on Linux X11 where scrot/import/xwd leave only process-creation records (auditd execve) and no native capture log. On Windows the capture APIs (GetDC/BitBlt/CopyFromScreen) are not logged by default; detection relies on EDR behavioral heuristics, Sysmon process creation (nircmd.exe, powershell.exe) and AMSI/script-block logging (Event ID 4104) for the PowerShell variant. Meterpreter screenshot runs in memory with no child process, so the main tell is the C2 channel itself. macOS is the exception: since 10.15 screencapture and any screen-recording API require explicit Screen Recording permission in TCC, which prompts the user and is recorded (TCC.db). On any OS the staged image files written to temp and their later exfil are a reliable secondary signal.

## Remediation

On macOS keep TCC Screen Recording consent locked down and MDM-enforced so rogue processes cannot capture silently. Deploy EDR that flags processes calling screen-capture APIs without a legitimate UI reason, and alert on unexpected image files written to temp directories or staged for exfil. Restrict and monitor RDP/VNC, apply DLP to outbound image uploads, and use session watermarking on sensitive VDI so leaked captures are traceable. Enable PowerShell script-block logging and AMSI to catch System.Drawing capture scripts, and enforce application allowlisting (WDAC/AppLocker) to block unsigned tools such as nircmd.

## References

- https://attack.mitre.org/techniques/T1113/
- https://docs.rapid7.com/metasploit/meterpreter-standard-api-commands/

