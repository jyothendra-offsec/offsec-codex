---
id: RECON-CODE-SECRETS
title: "Code Repository and Public Secret Reconnaissance"
category: reconnaissance
attack: ["T1593.003", "T1589.001"]
platforms: ["web", "cloud"]
tags: ["osint", "secrets", "github-dork", "credentials", "scm"]
tools: ["trufflehog", "gitleaks", "gh", "github-dorks"]
risk: low
---
# Code Repository and Public Secret Reconnaissance

> **ATT&CK:** T1593.003, T1589.001 · **Category:** Reconnaissance · **Platforms:** web, cloud · **OPSEC risk:** low

## Overview

Developers routinely leak API keys, cloud credentials, tokens, private keys and internal URLs into public source-code hosts (GitHub, GitLab, Bitbucket), package registries and commit history. Scanning an organization's public repos and dorking code search surfaces live secrets and internal infrastructure detail that can grant direct access without exploitation. Because history is preserved, secrets removed from the latest commit are still recoverable from prior commits.

## Commands

```bash
# Scan all public repos of an org; --only-verified actively validates each candidate credential to cut false positives, reporting only live secrets.
trufflehog github --org=<ORG> --only-verified
# Deep-scan a single repo's full commit history (including deleted/rewritten content) with machine-readable output.
trufflehog git https://github.com/<ORG>/<REPO>.git --since-commit <COMMIT> --json
# Run gitleaks over a locally cloned repo's history using its default/custom regex rules; writes findings to <OUT_JSON>.
gitleaks git <REPO_PATH> -v --report-format json --report-path <OUT_JSON>
# Scan files on disk (uncommitted/working tree or an unpacked archive) rather than git history.
gitleaks dir <REPO_PATH> -v
# GitHub code search dork for AWS access-key prefixes across the org's code; vary the term (e.g. 'password', 'api_key', 'BEGIN RSA PRIVATE KEY', '<DOMAIN>').
gh search code --owner <ORG> "AKIA"
```

## Detection & OPSEC

Passive toward the target organization: cloning and scanning public repos touches GitHub/GitLab, not victim infrastructure, so no target-side logs are generated. The main signals are provider-side and operator-side - GitHub records API/search usage and rate-limits unauthenticated or token traffic, and TruffleHog's --only-verified actually calls the credential's provider (e.g. AWS STS, Slack) to test validity, which can produce an authentication event in the credential owner's/provider's logs and may alert them. Keep cloned repos and JSON reports (which contain live secrets) in access-controlled scratch storage, and treat verification of any secret as a potentially logged action to confirm is in scope.

## Remediation

Adopt pre-commit and server-side secret scanning (gitleaks, TruffleHog, GitHub Secret Scanning with push protection) to block secrets before they land. Never commit credentials: use secret managers (Vault, AWS/GCP Secrets Manager), environment injection, and .gitignore for config. Treat any exposed secret as compromised - rotate/revoke immediately rather than only deleting the commit, since history and forks retain it. Enforce least-privilege, short-lived and IP-scoped credentials, audit public repos and org visibility regularly, and enable provider alerting on anomalous use of leaked keys.

## References

- https://attack.mitre.org/techniques/T1593/003/
- https://github.com/trufflesecurity/trufflehog
- https://github.com/gitleaks/gitleaks

