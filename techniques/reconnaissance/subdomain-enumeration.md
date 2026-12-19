---
id: RECON-SUBDOMAIN-ENUM
title: "Subdomain Enumeration"
category: reconnaissance
attack: ["T1590.002", "T1596.001", "T1596.003"]
platforms: ["network", "web"]
tags: ["subdomains", "dns", "subfinder", "amass", "ct-logs"]
tools: ["subfinder", "amass", "assetfinder", "dnsx", "puredns"]
risk: medium
---
# Subdomain Enumeration

> **ATT&CK:** T1590.002, T1596.001, T1596.003 · **Category:** Reconnaissance · **Platforms:** network, web · **OPSEC risk:** medium

## Overview

Discovering a target's subdomains expands the external attack surface and frequently reveals forgotten dev/staging hosts, admin panels, and legacy apps. It is almost always the first step of an external engagement. Passive methods (certificate transparency logs, passive DNS, OSINT aggregators) touch no target infrastructure, while active DNS brute-forcing hits the target's authoritative name servers directly.

## Commands

```bash
# Passive enumeration across all configured sources (CT logs, passive DNS, search engines).
subfinder -d <DOMAIN> -all -recursive -o subs.txt
# OWASP Amass passive mode — aggregates many OSINT data sources without querying the target.
amass enum -passive -d <DOMAIN> -o amass.txt
# Active mode with DNS brute-forcing and resolution — noisier, hits target name servers.
amass enum -active -d <DOMAIN> -brute -o amass_active.txt
# Harvest hostnames from certificate transparency logs via crt.sh (maps to ATT&CK T1596.003, Digital Certificates).
curl -s "https://crt.sh/?q=%25.<DOMAIN>&output=json" | jq -r '.[].name_value' | sort -u
# Fast passive collection of subdomains from public sources.
assetfinder --subs-only <DOMAIN>
# Resolve the discovered candidates and keep only live hosts with their A records.
cat subs.txt | dnsx -silent -a -resp
# High-speed DNS brute-force using a trusted mass-resolver list (handles wildcard filtering).
puredns bruteforce <WORDLIST> <DOMAIN> -r resolvers.txt
```

## Detection & OPSEC

Passive techniques (crt.sh, subfinder, amass passive, assetfinder) query third-party datasets — certificate transparency, passive-DNS providers, search engines — and are invisible to the target's SOC, which has no telemetry for them. Active brute-forcing (amass active, puredns) sends large volumes of queries to the target's authoritative name servers; this appears in DNS query logs (e.g., BIND querylog) and resolver/firewall telemetry, and a burst of NXDOMAIN responses for guessed labels is a strong recon indicator. Wildcard DNS records can poison brute-force results, so defenders sometimes see brute attempts producing many false positives. Prefer passive-first to stay quiet, and throttle active resolution to blend with normal query volume.

## Remediation

Monitor certificate transparency logs for your own domains (crt.sh, Cert Spotter, Meta/Google CT monitors) to catch unexpected or rogue certificates that leak hostnames. Use split-horizon DNS so internal names never resolve on public servers, and prune stale/orphaned records to shrink the surface. Avoid predictable hostnames (dev1, staging, vpn, jenkins). Rate-limit authoritative DNS (Response Rate Limiting) and alert on sustained high NXDOMAIN rates from single sources. Where appropriate, use wildcard certificates to avoid enumerating per-host names in CT logs (weigh against the loss of per-host revocation granularity).

## References

- https://attack.mitre.org/techniques/T1590/002/
- https://attack.mitre.org/techniques/T1596/003/
- https://github.com/projectdiscovery/subfinder
- https://github.com/owasp-amass/amass

