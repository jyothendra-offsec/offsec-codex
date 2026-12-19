---
id: RECON-CERT-TRANSPARENCY
title: "Certificate Transparency Log Mining"
category: reconnaissance
attack: ["T1596.003", "T1590.002"]
platforms: ["web", "network"]
tags: ["certificate-transparency", "ct-logs", "subdomains", "tls", "passive-recon"]
tools: ["curl", "jq", "subfinder", "tlsx"]
risk: low
---
# Certificate Transparency Log Mining

> **ATT&CK:** T1596.003, T1590.002 · **Category:** Reconnaissance · **Platforms:** web, network · **OPSEC risk:** low

## Overview

Publicly trusted certificate authorities are required to log every issued certificate to append-only Certificate Transparency (CT) logs. Mining these logs (via aggregators like crt.sh or directly) reveals the Subject CN and all Subject Alternative Names an organization has ever requested certificates for - routinely exposing internal, staging and short-lived hostnames that never appear in DNS or on the main site. It is a purely passive, high-yield source for mapping an organization's hostname footprint.

## Commands

```bash
# Query crt.sh for all certs matching the domain wildcard, extract SAN/CN values, strip wildcard prefixes and de-duplicate into a hostname list.
curl -s "https://crt.sh/?q=%25.<DOMAIN>&output=json" | jq -r '.[].name_value' | sed 's/\*\.//g' | sort -u
# Use subfinder's crt.sh source specifically to pull CT-derived subdomains in a pipeline-friendly form.
subfinder -d <DOMAIN> -sources crtsh -silent
# Connect to a live host and read the Subject Alternative Names and Common Name straight from the presented TLS certificate to find co-hosted names.
tlsx -u <TARGET>:443 -san -cn -silent
# Scrape certificate SANs across the domain's hosts to expand the discovered hostname set.
cero <DOMAIN>
```

## Detection & OPSEC

Passive and invisible to the target: crt.sh and CT-log queries hit public aggregators, and the only requests that reach the organization are optional live-certificate reads (tlsx/cero) - a single ordinary TLS handshake per host that is indistinguishable from normal traffic. No brute forcing and no target-side enumeration logs are generated. Operator-side, aggregators may rate-limit heavy querying. Note CT data can include expired or never-deployed names, so validate which discovered hosts are actually live before acting on them.

## Remediation

CT logging is mandatory for publicly trusted certificates and cannot be opted out of, so treat all public-CA certificate names as disclosed. Avoid naming sensitive internal systems in public certificates - use an internal CA for internal-only names, or wildcard certificates where appropriate so individual hostnames are not enumerable. Proactively monitor CT logs for your domains (e.g. certspotter, crt.sh RSS, Cert Spotter/Facebook CT monitors) to detect shadow IT and mis-issuance early, and tie certificate issuance to an approval/inventory process.

## References

- https://attack.mitre.org/techniques/T1596/003/
- https://certificate.transparency.dev/
- https://crt.sh/

