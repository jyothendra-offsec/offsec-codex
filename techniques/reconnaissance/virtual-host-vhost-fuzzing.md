---
id: RECON-VHOST-FUZZ
title: "Virtual Host (VHost) Fuzzing"
category: reconnaissance
attack: ["T1595.003", "T1595"]
platforms: ["web", "network"]
tags: ["vhost", "web-recon", "http-host-header", "wordlist-scanning"]
tools: ["ffuf", "gobuster", "wfuzz", "curl"]
risk: medium
---
# Virtual Host (VHost) Fuzzing

> **ATT&CK:** T1595.003, T1595 · **Category:** Reconnaissance · **Platforms:** web, network · **OPSEC risk:** medium

## Overview

Many web servers host multiple sites (virtual hosts) on a single IP address, selected by the HTTP Host header. Virtual-host fuzzing sends the same IP a large wordlist of candidate hostnames in the Host header to uncover internal, staging, admin or forgotten applications that are not resolvable via public DNS. It frequently exposes attack surface that subdomain enumeration alone misses because the names never appear in DNS.

## Commands

```bash
# Fuzz the Host header against the target IP; filter out the default-vhost response by its byte size (<BASELINE_SIZE>) so only differing vhosts remain.
ffuf -w <WORDLIST> -u https://<TARGET>/ -H "Host: FUZZ.<DOMAIN>" -fs <BASELINE_SIZE>
# Auto-calibration (-ac) learns the baseline/wildcard response automatically instead of a hand-picked -fs; good when response sizes vary.
ffuf -w <WORDLIST> -u http://<TARGET>/ -H "Host: FUZZ.<DOMAIN>" -ac
# gobuster vhost mode; --append-domain appends the base <DOMAIN> to each wordlist entry (required in gobuster >=3.2 which no longer appends by default).
gobuster vhost -u http://<TARGET> -w <WORDLIST> --append-domain -t 20
# Match on interesting status codes to surface restricted (403) or redirecting (30x) internal vhosts worth manual review.
ffuf -w <WORDLIST> -u https://<TARGET>/ -H "Host: FUZZ.<DOMAIN>" -mc 200,301,302,403 -ac
# Manually confirm a hit found by the fuzzer and compare its status/size against the default vhost to rule out false positives.
curl -s -H "Host: <VHOST>.<DOMAIN>" https://<TARGET>/ -k -o /dev/null -w "status=%{http_code} size=%{size_download}\n"
```

## Detection & OPSEC

Highly noisy and fully active. Every request hits the web server's access log with a distinct, often non-resolving Host header (e.g. Apache combined log, Nginx access.log, IIS W3C logs), producing hundreds-to-thousands of entries from one source IP in seconds. WAFs/CDNs (Cloudflare, Akamai, AWS WAF) and reverse proxies readily rate-limit or block the pattern; many wordlist entries return the default vhost, creating an obvious fan-out signature. SIEM rules that count distinct Host headers per source IP, or 404/400 spikes, will flag it. To reduce noise, throttle with -rate/-p, randomize User-Agent, and prune wordlists; never assume it is stealthy.

## Remediation

Configure an explicit default/catch-all virtual host that returns a generic 404 or 444 for unknown Host headers so undefined names leak nothing. Enforce strict Host-header validation / allowlists at the reverse proxy or WAF and drop requests whose Host does not match a served site. Keep staging, admin and internal apps on separate, network-segmented hosts behind VPN or mTLS rather than co-hosted by Host header. Deploy rate limiting and anomaly detection on request volume and unique Host values per source IP, and remove decommissioned vhosts from live servers.

## References

- https://attack.mitre.org/techniques/T1595/003/
- https://book.hacktricks.xyz/network-services-pentesting/pentesting-web
- https://github.com/ffuf/ffuf

