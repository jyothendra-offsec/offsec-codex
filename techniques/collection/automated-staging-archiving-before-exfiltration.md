---
id: COL-ARCHIVE-STAGING
title: "Automated Staging & Archiving Before Exfiltration"
category: collection
attack: ["T1074.001", "T1560.001", "T1119"]
platforms: ["windows", "linux", "macos"]
tags: ["staging", "archive", "7zip", "rar", "compression"]
tools: ["7-zip", "rar", "tar", "powershell", "openssl"]
risk: medium
---
# Automated Staging & Archiving Before Exfiltration

> **ATT&CK:** T1074.001, T1560.001, T1119 · **Category:** Collection · **Platforms:** windows, linux, macos · **OPSEC risk:** medium

## Overview

Before exfiltration, collected files are consolidated into a local staging directory and compressed (often encrypted) into one archive to shrink transfer size, defeat content-inspection DLP, and make egress a single predictable operation. Password-protected RAR/7z with encrypted headers is the classic pattern because it hides both contents and file names, and split/volume archives chunk data under egress size thresholds. This step bridges collection and exfiltration and is highly detectable at the command line even when the archive itself is opaque.

## Commands

```bash
# Gather documents by type into a hidden local staging directory (T1074.001 / T1119).
mkdir -p /tmp/.cache/stage && find /home -type f \( -name '*.docx' -o -name '*.xlsx' -o -name '*.pdf' \) -exec cp --parents {} /tmp/.cache/stage/ \;
# Compress the staging tree with tar+gzip into a single transferable file.
tar -czf /tmp/.cache/stage.tar.gz -C /tmp/.cache stage
# 7-Zip archive with header encryption (-mhe=on) so file names as well as contents are hidden from DLP.
7z a -t7z -mhe=on -p'<PASSWORD>' C:\Windows\Temp\s.7z C:\loot\*
# WinRAR recursive, header-encrypted (-hp) archive split into 25 MB volumes to stay under egress limits.
rar a -r -hp'<PASSWORD>' -v25m C:\Windows\Temp\s.rar C:\loot\
# Native PowerShell archiving when no third-party binary is available (no content encryption).
Compress-Archive -Path C:\loot\* -DestinationPath C:\Windows\Temp\s.zip
# Encrypt the archive so network/endpoint DLP cannot inspect its contents in transit.
openssl enc -aes-256-cbc -pbkdf2 -salt -in /tmp/.cache/stage.tar.gz -out /tmp/.cache/stage.enc -k '<PASSWORD>'
# Split the encrypted archive into sub-threshold chunks for staged, low-and-slow exfiltration.
split -b 25m /tmp/.cache/stage.enc /tmp/.cache/part_
```

## Detection & OPSEC

Command-line/process-creation telemetry is the primary detection surface — Sysmon Event ID 1 and Security 4688 (with command-line auditing) capture archiving utilities invoked with password/encryption switches, and rules keying on rar.exe ... -hp, 7z ... -p -mhe, or an archiver with an abnormal parent (e.g. w3wp.exe or an Office app spawning 7z.exe) are high-fidelity; this specific pattern is a long-standing APT indicator. Renaming the binary (7za, a.exe) evades name-based rules but the tell-tale flags remain on the command line. PowerShell Compress-Archive is captured by script-block logging (Event ID 4104). File-creation events (Sysmon 11) show large archives written to staging-prone paths (Temp, ProgramData, the recycle bin), often immediately preceded by a burst of file reads (4663) feeding one process — a strong collect-then-archive sequence. Encrypted archives defeat content inspection but the creation behavior and subsequent outbound transfer are still observable.

## Remediation

Alert on archive creation with password/encryption flags (-hp, -p, -mhe) and on archiver processes with unexpected parent processes, using Sysmon/4688 command-line logging feeding the SIEM. Enable PowerShell script-block (4104) and module logging. Restrict unapproved archiving tools with AppLocker/WDAC and baseline legitimate business use. Apply file integrity monitoring and SACL auditing to common staging directories (Temp, ProgramData, recycle bin). Correlate mass file reads to archive creation to outbound connection as a behavioral rule in EDR. Enforce egress filtering, proxy inspection and DLP that flags large or chunked encrypted uploads, and monitor NetFlow for unusual outbound volume to new destinations.

## References

- https://attack.mitre.org/techniques/T1560/001/
- https://attack.mitre.org/techniques/T1074/001/
- https://redcanary.com/threat-detection-report/techniques/archive-collected-data/

