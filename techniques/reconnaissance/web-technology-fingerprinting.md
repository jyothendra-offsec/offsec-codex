---
id: RECON-WEB-TECH-FINGERPRINT
title: "Web Technology Fingerprinting"
category: reconnaissance
attack: ["T1592.002", "T1594", "T1595.002"]
platforms: ["web"]
tags: ["fingerprinting", "whatweb", "httpx", "webanalyze"]
tools: ["whatweb", "httpx", "nuclei", "webanalyze"]
risk: medium
---
# Web Technology Fingerprinting

> **ATT&CK:** T1592.002, T1594, T1595.002 · **Category:** Reconnaissance · **Platforms:** web · **OPSEC risk:** medium

## Overview

Technology fingerprinting identifies the web server, frameworks, CMS, libraries, and their versions behind a site, so the tester can match findings to known vulnerabilities and tailored attacks. It ranges from passive header inspection and a single page fetch to active probing that requests known fingerprint files. It typically runs right after host discovery and before targeted exploitation.

## Commands

```bash
# Passively read response headers (Server, X-Powered-By, Set-Cookie) for version hints.
curl -sI https://<TARGET>
# Aggressive fingerprinting (level 3): identifies CMS, plugins, and versions via extra requests.
whatweb -a 3 https://<TARGET>
# Probe a host and report title, detected technologies, status, and server header.
httpx -u https://<TARGET> -title -tech-detect -status-code -server
# Bulk technology detection across many hosts with JSON output.
cat hosts.txt | httpx -tech-detect -json -o httpx.json
# Run ProjectDiscovery technology-detection templates against the target.
nuclei -u https://<TARGET> -t http/technologies/
# Identify frameworks and libraries using Wappalyzer-style fingerprints (maintained Go CLI); run 'webanalyze -update' first. The Wappalyzer browser extension does the same interactively during normal browsing.
webanalyze -host https://<TARGET> -crawl 1
```

## Detection & OPSEC

Passive fingerprinting — reading Server/X-Powered-By headers, one normal page fetch, or the Wappalyzer extension during ordinary browsing — looks like regular web traffic and is low-noise. Active aggressive modes (whatweb -a 3, nuclei technology templates, and especially older scanners like nikto) send many probe requests for known marker files and distinctive paths, which appear in web access logs and are flagged by WAFs; their default User-Agents are well-known and easily matched. A SOC sees unusual requests to version/config/marker files, scanner User-Agents, and short request bursts from one source.

## Remediation

Suppress version-disclosing headers (Nginx: server_tokens off; Apache: ServerTokens Prod and ServerSignature Off; remove X-Powered-By) and keep all components patched so any disclosed versions are not exploitable. Put the app behind a WAF that detects scanner signatures and known probe paths and applies rate-limiting. Remove default, sample, and readme files that fingerprinters key on, and disable verbose error pages that reveal stack details. Monitor access logs for scanner User-Agents and fingerprinting request patterns, and alert on bursts of requests to version/marker files.

## References

- https://attack.mitre.org/techniques/T1592/002/
- https://github.com/urbanadventurer/WhatWeb
- https://github.com/projectdiscovery/httpx
- https://github.com/rverton/webanalyze

