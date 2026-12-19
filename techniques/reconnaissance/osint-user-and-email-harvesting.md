---
id: RECON-OSINT-EMAIL-HARVEST
title: "OSINT User and Email Harvesting"
category: reconnaissance
attack: ["T1589.002", "T1589.003", "T1593.002", "T1593.001"]
platforms: ["any"]
tags: ["osint", "theharvester", "email", "username"]
tools: ["theHarvester", "holehe", "maigret", "h8mail"]
risk: low
---
# OSINT User and Email Harvesting

> **ATT&CK:** T1589.002, T1589.003, T1593.002, T1593.001 · **Category:** Reconnaissance · **Platforms:** any · **OPSEC risk:** low

## Overview

OSINT harvesting collects employee names, email addresses, usernames, and the format of corporate email (e.g., first.last@) from public sources — search engines, social media, certificate logs, and breach/OSINT data brokers. The output seeds password-spraying targets, phishing pretexts, and account-takeover testing in authorized engagements. It is overwhelmingly passive and does not touch the target's infrastructure.

## Commands

```bash
# Harvest emails, names, and subdomains across all configured sources, capped at 500 results.
theHarvester -d <DOMAIN> -b all -l 500
# Query selected sources and write an HTML report.
theHarvester -d <DOMAIN> -b bing,duckduckgo,crtsh -f report.html
# Check which online services a given email address is registered on (no password-reset email is sent to the target).
holehe <EMAIL>
# Enumerate accounts tied to a username across hundreds of sites.
maigret <USER>
# Query breach datasets for an email (use only authorized/licensed data sources).
h8mail -t <EMAIL>
# Enumerate known email addresses and the detected email pattern for a domain.
curl -s "https://api.hunter.io/v2/domain-search?domain=<DOMAIN>&api_key=<API_KEY>"
```

## Detection & OPSEC

This phase is almost entirely passive and invisible to the target — queries hit search engines, social media, CT logs, and breach/OSINT brokers, not the victim's systems, so a defending SOC generally has no telemetry for it. Rate-limiting or logging, where it exists, lives with the third-party provider (search engine, social network, API vendor), not the target. The first target-visible signal usually comes later, when harvested emails are used for phishing or password spraying, surfacing in email-gateway and authentication logs. Breach-data lookups must use authorized/licensed sources to stay within engagement scope and legal bounds.

## Remediation

The underlying data is public, so defense centers on reducing exposure and hardening downstream: minimize PII on public profiles, and recognize that predictable email formats aid attackers. Subscribe to breach-exposure monitoring (e.g., Have I Been Pwned domain monitoring) to detect leaked corporate credentials, and enforce phishing-resistant MFA (FIDO2/WebAuthn) so harvested credentials alone are insufficient. Run security-awareness and phishing-simulation training, monitor authentication logs for credential-stuffing with harvested addresses, register and watch look-alike domains, and scrub employee emails from public code repositories and document metadata.

## References

- https://attack.mitre.org/techniques/T1589/
- https://github.com/laramies/theHarvester
- https://haveibeenpwned.com/

