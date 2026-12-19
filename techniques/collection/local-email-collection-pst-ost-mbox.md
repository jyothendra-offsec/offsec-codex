---
id: COL-LOCAL-EMAIL-PST
title: "Local Email Collection (PST/OST/mbox)"
category: collection
attack: ["T1114.001"]
platforms: ["windows", "linux", "macos"]
tags: ["email", "pst", "ost", "mbox", "outlook"]
tools: ["readpst", "libpst", "powershell", "grep"]
risk: medium
---
# Local Email Collection (PST/OST/mbox)

> **ATT&CK:** T1114.001 · **Category:** Collection · **Platforms:** windows, linux, macos · **OPSEC risk:** medium

## Overview

Mail is collected directly from on-host stores instead of the mail server: Outlook PST/OST on Windows, mbox/Maildir and Thunderbird profiles on Linux, and Apple Mail .emlx files on macOS. This yields correspondence, attachments and credentials without authenticating to Exchange/M365, so it avoids the mailbox-audit telemetry that server-side collection generates. PST archives are fully parseable offline; a live OST is locked by Outlook and usually must be copied from a shadow copy or converted while Outlook is closed.

## Commands

```bash
# Locate Outlook stores; defaults are %USERPROFILE%\Documents\Outlook Files and %LOCALAPPDATA%\Microsoft\Outlook.
Get-ChildItem -Path $env:USERPROFILE -Recurse -Include *.pst,*.ost -ErrorAction SilentlyContinue | Select-Object FullName,Length
# Convert a PST into mbox files, recreating the original folder hierarchy (-r) for easy searching.
readpst -r -o <OUTDIR> "<PST_PATH>"
# Write each message to its own file with a .eml extension in MIME format (-e) for per-message triage and attachment carving.
readpst -e -o <OUTDIR> "<PST_PATH>"
# Collect Linux system mailbox, Maildir and Thunderbird profiles in one archive for offline review.
tar -czf /tmp/.cache/mail.tgz /var/mail/<USER> ~/Maildir ~/.thunderbird 2>/dev/null
# Enumerate the Apple Mail on-disk message store on macOS before copying the relevant accounts.
find ~/Library/Mail -name '*.emlx' -print
# Keyword-search the converted/extracted mail for secrets and keys.
grep -riE 'password|vpn|credential|secret|BEGIN (RSA|OPENSSH) PRIVATE KEY' <OUTDIR>/
```

## Detection & OPSEC

Local mail collection is mostly file I/O, so it produces little network telemetry compared with EWS/Graph collection (which writes mailbox-audit events like MailItemsAccessed). The high-signal artifacts are process creation of mail-parsing tools such as readpst (Sysmon Event ID 1 / Security 4688 with the .pst path on the command line) and any non-Outlook process opening *.ost/*.pst, which EDR file-access rules flag as anomalous; copying stores to a staging dir yields Sysmon 11 (file create). A live OST is held open by OUTLOOK.EXE, so direct copies fail with a sharing violation — reaching for Volume Shadow Copy or esentutl to grab it is itself suspicious. If SACLs are set on mail-store directories, reads raise 4663. Bulk creation of .eml/.mbox output and sudden CPU from conversion are secondary indicators.

## Remediation

Block user PST creation/growth via Group Policy or the Outlook registry values DisablePst and PstDisableGrow, and prefer online mode to shrink large cached OSTs. Encrypt endpoints (BitLocker/FileVault) and restrict interactive/local-admin access to user profiles. Configure EDR to alert on non-Outlook processes opening *.pst/*.ost and on known mail-parsing utilities (readpst, libpst). Apply Microsoft Purview endpoint DLP and sensitivity labels to detect and block .pst/.eml exfiltration, and enable mailbox audit logging so server-side access is still visible. Use retention/archive policies to limit how much mail lives on endpoints, and monitor for VSS/esentutl use against Outlook stores.

## References

- https://attack.mitre.org/techniques/T1114/001/
- https://manpages.debian.org/testing/pst-utils/readpst.1.en.html
- https://learn.microsoft.com/en-us/microsoft-365-apps/outlook/manage/pst-files-are-not-recommended

