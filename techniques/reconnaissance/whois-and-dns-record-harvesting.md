---
id: RECON-WHOIS-DNS-RECORDS
title: "WHOIS and DNS Record Harvesting"
category: reconnaissance
attack: ["T1596.002", "T1590.002", "T1590.001"]
platforms: ["network", "web"]
tags: ["whois", "dns", "osint", "asn", "domain-recon"]
tools: ["whois", "dig", "host", "dnsrecon"]
risk: low
---
# WHOIS and DNS Record Harvesting

> **ATT&CK:** T1596.002, T1590.002, T1590.001 · **Category:** Reconnaissance · **Platforms:** network, web · **OPSEC risk:** low

## Overview

WHOIS and DNS record harvesting collects registration metadata (registrar, registrant org where not redacted, creation/expiry dates, nameservers) and resolves the full set of DNS record types (A, AAAA, MX, NS, TXT, SOA, CNAME) for a domain. This reveals mail providers, SPF/DKIM/DMARC posture, hosting/CDN relationships, and IP/ASN ownership that scopes further recon. It is almost entirely passive, querying registries and resolvers rather than the target.

## Commands

```bash
# Pull registration metadata and the authoritative nameservers; much registrant PII is now GDPR-redacted but org, dates and NS usually remain.
whois <DOMAIN>
# Request all record types in one query; many resolvers now return a minimal RFC 8482 response, so follow up with per-type queries.
dig <DOMAIN> ANY +noall +answer
# Reliably enumerate each record type individually; TXT often exposes SPF/DKIM/DMARC and third-party verification tokens.
for t in A AAAA MX NS TXT SOA CNAME; do dig +short <DOMAIN> $t; done
# Standard enumeration of common record types plus SOA/NS, consolidated into one report.
dnsrecon -d <DOMAIN> -t std
# Query a routing registry for route objects announced by an ASN to map the org's owned IP prefixes.
whois -h whois.radb.net -- '-i origin <ASN>', note
```

## Detection & OPSEC

Low risk and effectively passive from the target's perspective: WHOIS queries hit registrar/registry servers and DNS lookups hit public or the domain's authoritative resolvers, blending into normal internet traffic rather than appearing as an attack. The main caveats are operator-side - WHOIS providers rate-limit and log queries, and 'dig ANY' is unusual enough that some authoritative servers log or refuse it. No brute forcing is involved, so there is no NXDOMAIN flood to detect, making this one of the safest first steps.

## Remediation

Use WHOIS privacy/redaction and keep registrant contact details out of public records to limit social-engineering fodder. Minimize informational leakage in DNS: avoid HINFO/verbose TXT records, scope SPF/DMARC to what is required, and use split-horizon DNS so internal records never resolve publicly. Enable registrar and registry locks to prevent unauthorized transfers, monitor WHOIS/DNS for unexpected changes, and remember that IP/ASN ownership is public - segment and protect those ranges accordingly.

## References

- https://attack.mitre.org/techniques/T1596/002/
- https://book.hacktricks.xyz/generic-methodologies-and-resources/external-recon-methodology
- https://datatracker.ietf.org/doc/html/rfc8482

