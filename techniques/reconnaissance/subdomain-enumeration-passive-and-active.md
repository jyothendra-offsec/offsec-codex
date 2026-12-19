---
id: RECON-SUBDOMAIN-ENUM-2
title: "Subdomain Enumeration (Passive and Active)"
category: reconnaissance
attack: ["T1590.002", "T1596.001", "T1595.003"]
platforms: ["network", "web"]
tags: ["subdomains", "dns", "passive-dns", "dns-bruteforce", "attack-surface"]
tools: ["subfinder", "amass", "assetfinder", "puredns", "dnsx", "shuffledns"]
risk: low
---
# Subdomain Enumeration (Passive and Active)

> **ATT&CK:** T1590.002, T1596.001, T1595.003 · **Category:** Reconnaissance · **Platforms:** network, web · **OPSEC risk:** low

## Overview

Subdomain enumeration maps an organization's DNS-facing footprint by combining passive sources (passive-DNS aggregators, search engines, CT logs, threat-intel APIs) with active resolution and wordlist brute forcing. It surfaces forgotten hosts, staging/dev environments, and legacy apps that expand the external attack surface. Passive methods query third-party datasets and are invisible to the target; active resolution and brute forcing query the target's (or public) resolvers directly.

## Commands

```bash
# Passive aggregation across all configured sources; -silent emits only hostnames for piping into resolvers.
subfinder -d <DOMAIN> -all -silent -o <OUT>
# Passive OSINT enumeration from amass's source set; add '-active' only within scope to also attempt resolution and basic scraping.
amass enum -passive -d <DOMAIN> -o <OUT>
# Quick passive collector; --subs-only restricts output to subdomains for chaining.
assetfinder --subs-only <DOMAIN>
# Mass DNS brute force with wildcard filtering; <RESOLVERS> is a file of trusted public resolvers to avoid poisoning results.
puredns bruteforce <WORDLIST> <DOMAIN> -r <RESOLVERS>
# massdns-backed brute force with built-in wildcard handling; -mode resolve instead validates an existing candidate list.
shuffledns -d <DOMAIN> -w <WORDLIST> -r <RESOLVERS> -mode bruteforce
# Resolve a candidate list and keep only live hosts, printing the A records to confirm which subdomains are in use.
dnsx -l <SUBS_FILE> -a -resp -silent
```

## Detection & OPSEC

Passive sources (subfinder, amass -passive, assetfinder) touch third-party datasets, not the target, and leave no logs on the organization's infrastructure. Active resolution and especially high-rate brute forcing (puredns/shuffledns against the org's authoritative servers) generate large volumes of NXDOMAIN/query traffic that authoritative DNS logging, rate limits and some DNS firewalls will record and throttle. Prefer trusted public resolvers for brute forcing to avoid hammering the target directly and to dodge DNS response-rate limiting; throttle query rates and validate scope, as discovered hosts may belong to shared/CDN infrastructure outside the engagement.

## Remediation

Minimize public DNS exposure: use split-horizon DNS so internal names never resolve publicly, and keep non-production environments off public DNS or behind authentication. Monitor authoritative DNS query logs and Certificate Transparency for new or anomalous subdomains to detect shadow IT. Apply DNS response-rate limiting and remove stale records to prevent subdomain takeover of dangling CNAMEs. Maintain an authoritative asset inventory and periodically run the same enumeration against yourself to find exposure before adversaries do.

## References

- https://attack.mitre.org/techniques/T1590/002/
- https://github.com/projectdiscovery/subfinder
- https://book.hacktricks.xyz/generic-methodologies-and-resources/external-recon-methodology

