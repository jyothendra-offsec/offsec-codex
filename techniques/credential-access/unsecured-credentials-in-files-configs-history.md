---
id: CA-CREDS-IN-FILES
title: "Unsecured Credentials in Files, Configs & History"
category: credential-access
attack: ["T1552.001", "T1552.003", "T1552.004"]
platforms: ["linux", "windows", "any"]
tags: ["grep", "findstr", "secrets", "ssh-keys", "trufflehog"]
tools: ["grep", "findstr", "trufflehog", "gitleaks", "LaZagne"]
risk: low
---
# Unsecured Credentials in Files, Configs & History

> **ATT&CK:** T1552.001, T1552.003, T1552.004 · **Category:** Credential Access · **Platforms:** linux, windows, any · **OPSEC risk:** low

## Overview

Plaintext secrets are routinely left in config files, scripts, source repos, deployment manifests, cloud credential files, and shell history. After any foothold, searching the filesystem for these is one of the highest-yield, lowest-effort credential-access techniques and frequently gives direct privilege escalation or lateral movement (SSH keys, cloud tokens, DB and service passwords).

## Commands

```bash
# Linux: recursively grep common secret keywords (and inline private-key headers).
grep -rniE 'password|passwd|secret|api[_-]?key|token|BEGIN (RSA|OPENSSH) PRIVATE KEY' /home /var/www /etc /opt 2>/dev/null
# Locate SSH/TLS private keys (T1552.004).
find / \( -name 'id_rsa' -o -name 'id_ed25519' -o -name '*.pem' -o -name '*.ppk' \) 2>/dev/null
# Read common cloud/SCM credential stores.
cat ~/.aws/credentials ~/.git-credentials ~/.netrc ~/.config/gcloud/*.json 2>/dev/null
# Shell history often contains passwords/tokens passed on the command line (T1552.003).
cat ~/.bash_history ~/.zsh_history 2>/dev/null; history
# Windows: recursively search files for password strings.
findstr /si /c:"password" /c:"pwd" *.txt *.ini *.config *.xml *.ps1
# Windows: hunt for passwords stored in the registry (autologon, services).
reg query HKLM /f password /t REG_SZ /s & reg query HKCU /f password /t REG_SZ /s
# Scan a directory/repo for verified live secrets (gitleaks detect is the git-history equivalent).
trufflehog filesystem <PATH> --only-verified
```

## Detection & OPSEC

Generally low-signal: reads and searches are user-space and unprivileged unless they cross monitored paths. Noise comes from volume — recursive grep/findstr over large trees creates heavy file I/O and many open/read events that auditd, osquery, FIM or EDR can correlate, and spawning trufflehog/gitleaks/LaZagne adds process-execution telemetry (and the latter is AV-signatured). Access to sentinel files (e.g. ~/.aws/credentials, id_rsa) is a strong indicator where watches exist. Little to no network activity until secrets are used.

## Remediation

Store secrets in a dedicated manager (HashiCorp Vault, AWS/Azure/GCP secret managers, Windows Credential Manager) and inject at runtime rather than writing plaintext to disk. Enforce pre-commit and CI secret scanning (gitleaks/trufflehog) and rotate anything exposed. Lock down file permissions (chmod 600 private keys, 640 configs), disable plaintext-prompt history or scrub it, and deploy DLP plus auditd/FIM watches on sensitive paths. Prefer short-lived, scoped tokens and key-based auth with passphrases over long-lived static credentials.

## References

- https://attack.mitre.org/techniques/T1552/001/
- https://github.com/trufflesecurity/trufflehog
- https://book.hacktricks.xyz/linux-hardening/privilege-escalation

