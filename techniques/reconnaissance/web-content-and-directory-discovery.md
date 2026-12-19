---
id: RECON-WEB-CONTENT-DISCOVERY
title: "Web Content and Directory Discovery"
category: reconnaissance
attack: ["T1595.003", "T1594"]
platforms: ["web"]
tags: ["fuzzing", "ffuf", "feroxbuster", "directory-bruteforce"]
tools: ["ffuf", "feroxbuster", "gobuster", "dirsearch"]
risk: high
---
# Web Content and Directory Discovery

> **ATT&CK:** T1595.003, T1594 · **Category:** Reconnaissance · **Platforms:** web · **OPSEC risk:** high

## Overview

Content discovery brute-forces hidden directories, files, parameters, and virtual hosts on a web server using wordlists, surfacing admin panels, backup files, API endpoints, and config left in the webroot. It is a core step once a live web host is found. Tools differ mainly in speed and recursion: ffuf is a flexible general fuzzer, feroxbuster recurses and extracts links automatically, gobuster/dirsearch are classic directory brute-forcers.

## Commands

```bash
# Fuzz the path and match on interesting status codes; JSON output for later triage.
ffuf -u https://<TARGET>/FUZZ -w <WORDLIST> -mc 200,204,301,302,307,401,403 -o ffuf.json
# Append common extensions and filter out 404 responses.
ffuf -u https://<TARGET>/FUZZ -w <WORDLIST> -e .php,.html,.bak,.txt -fc 404
# Auto-calibrate to learn and filter the target's soft-404 / wildcard responses.
ffuf -u https://<TARGET>/FUZZ -w <WORDLIST> -ac
# Virtual-host fuzzing via the Host header; filter zero-length responses (tune -fs to the default-vhost size).
ffuf -u https://<TARGET>/ -H "Host: FUZZ.<DOMAIN>" -w <WORDLIST> -fs 0
# Recursive discovery (depth 2) with extensions.
feroxbuster -u https://<TARGET> -w <WORDLIST> -x php,html,txt -d 2 -o ferox.txt
# Also parse responses for links to discover unlinked paths; filter 404s.
feroxbuster -u https://<TARGET> --wordlist <WORDLIST> --extract-links --filter-status 404
# Classic directory brute-force with 50 threads and extensions.
gobuster dir -u https://<TARGET> -w <WORDLIST> -x php,txt -t 50 -o gobuster.txt
```

## Detection & OPSEC

Content discovery fires thousands of HTTP requests in a short window, the overwhelming majority to non-existent paths, so a flood of 404s (and 401/403s) from one source IP is the signature in web server access logs (Nginx/Apache), WAF logs (Cloudflare, AWS WAF, ModSecurity/CRS), and CDN analytics. Default tool User-Agents ('Fuzz Faster U Fool'/ffuf, 'feroxbuster', 'gobuster') are trivially fingerprinted unless overridden with a header flag. Sequential wordlist ordering and high request rate per IP are additional tells. A SOC sees 4xx spikes, elevated request rate per client, and scanner User-Agents, often triggering automatic rate-limits or blocks. Lower thread counts, randomized delays, and a browser-like User-Agent reduce the signal.

## Remediation

Put the app behind a WAF/CDN with managed bot rules and per-IP rate-limiting, and alert on high 4xx (especially 404/403) rates per source. Keep error responses uniform so 403-vs-404 differences do not leak which paths exist. Remove backup, source, and secret files from the webroot (.bak, .old, .git, .env, archives) and disable directory listing/autoindex. Use fail2ban or equivalent to block abusive clients, and monitor access logs for scanner User-Agents and burst patterns. Do not rely on obscurity: protect sensitive endpoints with authentication and authorization.

## References

- https://attack.mitre.org/techniques/T1595/003/
- https://github.com/ffuf/ffuf
- https://github.com/epi052/feroxbuster

