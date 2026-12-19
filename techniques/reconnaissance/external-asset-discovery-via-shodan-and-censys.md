---
id: RECON-SHODAN-CENSYS
title: "External Asset Discovery via Shodan and Censys"
category: reconnaissance
attack: ["T1596.005", "T1590"]
platforms: ["network", "cloud", "web"]
tags: ["osint", "attack-surface", "shodan", "censys", "passive-recon"]
tools: ["shodan", "censys", "nrich"]
risk: low
---
# External Asset Discovery via Shodan and Censys

> **ATT&CK:** T1596.005, T1590 · **Category:** Reconnaissance · **Platforms:** network, cloud, web · **OPSEC risk:** low

## Overview

Internet-wide scan databases such as Shodan and Censys continuously index exposed hosts, open ports, service banners, TLS certificates and product versions. Querying them maps an organization's external attack surface, finds forgotten or shadow assets, exposed admin panels, databases and ICS/IoT, and identifies vulnerable software versions, all without sending a single packet to the target. It is the standard passive first step in external pentests and red-team scoping.

## Commands

```bash
# One-time setup storing the API key for the Shodan CLI.
shodan init <API_KEY>
# Return DNS records and the hosts/ports Shodan associates with the organization's domain.
shodan domain <DOMAIN>
# Pivot on TLS certificate common name to find all hosts presenting the org's certificate, revealing assets outside known IP ranges.
shodan search 'ssl.cert.subject.CN:"<DOMAIN>" port:443' --fields ip_str,port,org,hostnames
# Full banner/port/vuln summary for a specific IP already in scope.
shodan host <TARGET>
# Censys equivalent certificate pivot (CLI v2); cross-check coverage gaps between the two datasets.
censys search 'services.tls.certificates.leaf_data.subject.common_name: <DOMAIN>' --index-type hosts
# Offline/bulk enrichment of IPs with Shodan's known open ports and CVEs without per-host API calls.
echo <TARGET> | nrich -
```

## Detection & OPSEC

Essentially invisible to the target: queries hit Shodan/Censys infrastructure, not the victim, so no logs appear on the organization's systems. Risk is to the operator's own attribution and ToS - API usage is tied to your account/key and subject to query quotas and provider logging, and CLI output can be preserved in your shell history. Note the data is cached and can be stale or incomplete, so findings must be validated before active testing; and verify scope, since a certificate pivot can surface assets outside the authorized engagement that you must not touch.

## Remediation

Maintain a continuously-updated external asset inventory and monitor Shodan/Censys yourself for your own IP ranges and certificates to catch unintended exposure. Reduce surface: close unnecessary ports, remove service-version and product banners where feasible, and put management interfaces behind VPN/zero-trust rather than the public internet. Avoid reusing/wildcarding certificates in ways that let one CN enumerate many hosts; use scoped certs and monitor Certificate Transparency logs. Run an attack-surface-management program and register with provider opt-out/notification where available.

## References

- https://attack.mitre.org/techniques/T1596/005/
- https://help.shodan.io/
- https://search.censys.io/search/definitions

