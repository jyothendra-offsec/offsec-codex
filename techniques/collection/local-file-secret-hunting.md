---
id: COL-FILE-SECRET-HUNTING
title: "Local File & Secret Hunting"
category: collection
attack: ["T1005", "T1552.001", "T1552.004", "T1083", "T1119"]
platforms: ["linux", "windows", "macos"]
tags: ["secrets", "credentials", "grep", "lazagne", "snaffler"]
tools: ["grep", "findstr", "ripgrep", "lazagne", "snaffler", "trufflehog"]
risk: medium
---
# Local File & Secret Hunting

> **ATT&CK:** T1005, T1552.001, T1552.004, T1083, T1119 · **Category:** Collection · **Platforms:** linux, windows, macos · **OPSEC risk:** medium

## Overview

Once you have code execution on a host, local file and secret hunting is usually the first collection step: enumerate the filesystem for configuration files, source code, SSH keys, cloud/dev credentials and history files holding plaintext passwords, API keys and tokens. On Linux/macOS this is done with recursive grep/find; on Windows with findstr and PowerShell Select-String, or automated with LaZagne (local credential stores) and Snaffler (domain file shares). Found secrets frequently enable lateral movement and privilege escalation.

## Commands

```bash
# Recursive, case-insensitive secret grep across common config file types on Linux/macOS (the brace list expands to one --include per extension in bash).
grep -rniI --include=*.{conf,cnf,config,env,ini,yml,yaml,json,xml,php} -E 'pass(word|wd)?|secret|api[_-]?key|token|PRIVATE KEY' / 2>/dev/null
# Locate SSH/private keys and credential files anywhere on the host.
find / \( -name 'id_rsa' -o -name 'id_ecdsa' -o -name '*.pem' -o -name '*.ppk' -o -name '.netrc' \) 2>/dev/null
# Check common cloud/dev credential stores in the user's home directory.
ls -la ~/.aws/credentials ~/.config/gcloud ~/.kube/config ~/.docker/config.json ~/.git-credentials 2>/dev/null
# Windows recursive (/s), skip-binary (/p), case-insensitive (/i), line-numbered (/n) search; space-separated terms are matched as an OR.
findstr /spin "password connectionString" C:\Users\*\*.txt C:\Users\*\*.xml C:\inetpub\*\web.config
# PowerShell equivalent returning the matching lines (-Include requires -Recurse to take effect).
Get-ChildItem C:\ -Recurse -Include *.config,*.xml,*.ini -ErrorAction SilentlyContinue | Select-String -Pattern 'password|connectionString|secret'
# LaZagne runs all modules to extract stored creds (browsers, Wi-Fi, databases, etc.); -oN writes a plaintext report.
lazagne.exe all -oN
# Auto-discovers reachable domain file shares and greps them for secrets; -s shows findings on the console, -o writes them to a file.
Snaffler.exe -s -o C:\Windows\Temp\snaffler.log
# Scan a directory or mounted share with entropy + detectors, returning only live/verified secrets.
trufflehog filesystem <TARGET_DIR> --only-verified
```

## Detection & OPSEC

Manual grep/find/findstr generate process-creation telemetry (Windows Sysmon Event ID 1 and Security Event ID 4688 for findstr.exe / powershell.exe; Linux auditd execve records) but no native 'file read' log unless object-access auditing (Event ID 4663) or auditd watch rules are configured on the target paths, so single greps are quiet. Mass-read tools are loud: Snaffler walks every reachable SMB share and triggers file-share access logging (Event ID 5140/5145) plus heavy network I/O, and both LaZagne and Snaffler are well-signatured by AV/EDR and usually blocked or alerted on at execution. PowerShell Select-String runs through AMSI and is captured by script-block logging (Event ID 4104). To reduce noise, prefer targeted greps over full-root recursion, scope to known config/home paths, and avoid dropping LaZagne/Snaffler binaries to disk (run known-signatured tooling only where the engagement rules permit).

## Remediation

Remove secrets from disk: store them in a secrets manager (HashiCorp Vault, AWS/GCP/Azure secret stores) and inject at runtime instead of baking them into .env/config/web.config files. Run credential scanners (gitleaks, trufflehog) in CI and across file servers to find pre-existing plaintext secrets, and rotate anything discovered. Enable object-access auditing / auditd watch rules on sensitive directories and SMB shares (4663/5145) and alert on broad recursive reads or a single principal touching many shares in a short window. Enforce least privilege on file shares and deploy host EDR/AV with application allowlisting to block LaZagne/Snaffler. Protect SSH keys with passphrases and tighten home-directory and key-file permissions (chmod 700 ~/.ssh, chmod 600 private keys).

## References

- https://attack.mitre.org/techniques/T1552/001/
- https://github.com/SnaffCon/Snaffler
- https://github.com/trufflesecurity/trufflehog

