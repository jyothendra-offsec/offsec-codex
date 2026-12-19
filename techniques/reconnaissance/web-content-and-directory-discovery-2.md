---
id: RECON-WEB-CONTENT-DISCOVERY-2
title: "Web Content and Directory Discovery"
category: reconnaissance
attack: ["T1595.003", "T1595"]
platforms: ["web"]
tags: ["content-discovery", "directory-bruteforce", "web-recon", "crawling"]
tools: ["feroxbuster", "ffuf", "gobuster", "dirsearch", "katana"]
risk: medium
---
# Web Content and Directory Discovery

> **ATT&CK:** T1595.003, T1595 · **Category:** Reconnaissance · **Platforms:** web · **OPSEC risk:** medium

## Overview

Content discovery enumerates hidden directories, files, endpoints and parameters on a web application by combining recursive wordlist brute forcing with crawling. It surfaces admin panels, backup files, API routes, config and source leftovers, and legacy functionality that are not linked from the main site, expanding the tested surface. Crawlers (katana) complement brute forcing by extracting links and endpoints from HTML and JavaScript.

## Commands

```bash
# Recursive directory/file brute force; -x appends extensions to each wordlist entry and recursion follows discovered directories.
feroxbuster -u https://<TARGET> -w <WORDLIST> -x php,txt,html -t 50
# Flexible fuzzer; -mc keeps only interesting status codes so 404s are suppressed. Swap the FUZZ position to fuzz parameters or extensions.
ffuf -w <WORDLIST> -u https://<TARGET>/FUZZ -mc 200,204,301,302,307,401,403
# Straightforward directory mode with extension expansion and adjustable thread count.
gobuster dir -u https://<TARGET> -w <WORDLIST> -x php,html,txt -t 30
# Opinionated scanner with built-in wordlists and smart extension handling; add -x <CODES> to exclude specific status codes.
dirsearch -u https://<TARGET> -e php,html,js
# Crawl to depth 5 with JavaScript parsing (-jc) to extract endpoints and links brute forcing alone would miss.
katana -u https://<TARGET> -d 5 -jc -o <OUT>
```

## Detection & OPSEC

Active and noisy against the application. Brute forcing produces large bursts of requests - mostly 404s - in web server access logs and is a textbook pattern for WAFs/CDNs (Cloudflare, Akamai, AWS WAF), which rate-limit, challenge or block the source and can get the scanning IP banned. Recursion multiplies request volume quickly. Reduce noise by lowering concurrency, applying request rate limits, using tuned/technology-specific wordlists instead of massive generic ones, randomizing User-Agent, and honoring any client-supplied throttling; never assume it is stealthy.

## Remediation

Deploy a WAF with rate limiting and anomaly detection tuned for enumeration bursts and high 404 rates per source. Remove sensitive files from the webroot (backups, .git, config, source), enforce authentication and authorization on non-public endpoints rather than relying on obscurity, and return consistent generic responses (custom 404) so valid vs invalid paths are harder to distinguish. Keep directory listing disabled, log and alert on content-discovery patterns, and retire legacy/orphaned functionality.

## References

- https://attack.mitre.org/techniques/T1595/003/
- https://github.com/epi052/feroxbuster
- https://owasp.org/www-project-web-security-testing-guide/

