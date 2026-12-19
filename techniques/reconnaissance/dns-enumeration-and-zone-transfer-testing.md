---
id: RECON-DNS-ENUM
title: "DNS Enumeration and Zone Transfer Testing"
category: reconnaissance
attack: ["T1590.002", "T1596.001"]
platforms: ["network", "web"]
tags: ["dns", "zone-transfer", "axfr", "dnsrecon"]
tools: ["dig", "dnsrecon", "dnsenum", "fierce"]
risk: medium
---
# DNS Enumeration and Zone Transfer Testing

> **ATT&CK:** T1590.002, T1596.001 · **Category:** Reconnaissance · **Platforms:** network, web · **OPSEC risk:** medium

## Overview

DNS enumeration collects a target's record set — name servers, mail servers, TXT/SPF/DMARC, SRV, and more — and tests for misconfigurations such as unrestricted zone transfers (AXFR) that dump an entire zone at once. It maps infrastructure, mail routing, and cloud/third-party dependencies early in an engagement. Standard lookups through public resolvers are quiet; direct queries to the target's authoritative servers and AXFR attempts are not.

## Commands

```bash
# Request all record types (many resolvers now refuse/limit ANY, per RFC 8482).
dig <DOMAIN> ANY +noall +answer
# List authoritative name servers and mail exchangers.
host -t ns <DOMAIN> && host -t mx <DOMAIN>
# Attempt a full zone transfer against a specific name server (succeeds only if misconfigured).
dig axfr @<NAMESERVER> <DOMAIN>
# Standard enumeration: A, AAAA, NS, SOA, MX, TXT, SRV records.
dnsrecon -d <DOMAIN> -t std
# Test every authoritative name server for zone-transfer misconfiguration.
dnsrecon -d <DOMAIN> -t axfr
# Comprehensive run: records, AXFR attempts, subdomain brute-force, and reverse lookups.
dnsenum <DOMAIN>
# DNS recon that brute-forces hostnames and probes neighboring IPs.
fierce --domain <DOMAIN>
# Reverse (PTR) lookup to map an IP back to a hostname.
dig -x <TARGET> +short
```

## Detection & OPSEC

Standard record lookups sent through public recursive resolvers (1.1.1.1, 8.8.8.8) are indistinguishable from normal traffic and invisible to the target. Queries sent directly to the target's authoritative servers (@ns) are logged there, and AXFR attempts in particular stand out — a refused zone-transfer request is a clear recon indicator in DNS server logs (e.g., BIND query log). Subdomain brute-forcing against authoritative servers shows up as NXDOMAIN bursts, and reverse-DNS sweeps query PTR records across an IP range. The noisiest actions are AXFR and brute-forcing; passive record lookups generate essentially no attributable signal.

## Remediation

Restrict zone transfers to authorized secondaries only (BIND: allow-transfer { <secondaries>; }; deny by default) and verify no public-facing NS answers AXFR from arbitrary clients. Use split-horizon DNS so internal records never resolve externally, and audit zones to remove stale or sensitive entries and over-sharing TXT records. Enable DNS query logging and alert on AXFR attempts and NXDOMAIN spikes from single sources. Rate-limit authoritative servers (Response Rate Limiting). DNSSEC protects integrity but not confidentiality, so it does not stop enumeration — it is complementary.

## References

- https://attack.mitre.org/techniques/T1590/002/
- https://github.com/darkoperator/dnsrecon
- https://book.hacktricks.xyz/network-services-pentesting/pentesting-dns

