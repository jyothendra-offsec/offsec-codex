---
id: RECON-DNS-ZONE-TRANSFER
title: "DNS Zone Transfer (AXFR)"
category: reconnaissance
attack: ["T1590.002"]
platforms: ["network"]
tags: ["dns", "axfr", "zone-transfer", "misconfiguration"]
tools: ["dig", "host", "dnsrecon", "fierce"]
risk: low
---
# DNS Zone Transfer (AXFR)

> **ATT&CK:** T1590.002 · **Category:** Reconnaissance · **Platforms:** network · **OPSEC risk:** low

## Overview

A DNS zone transfer (AXFR) is the mechanism authoritative servers use to replicate a zone to secondaries. Misconfigured nameservers that allow AXFR from arbitrary clients disclose the entire zone - every A/AAAA/CNAME/MX/TXT/SRV record - in a single request, instantly mapping internal and external hosts, mail infrastructure, and naming conventions. It is a classic high-impact misconfiguration and one of the fastest wins in DNS reconnaissance when present.

## Commands

```bash
# Enumerate the authoritative nameservers first; each is a candidate to attempt the transfer against.
dig ns <DOMAIN> +short
# Request a full zone transfer from a specific authoritative server; a dump of records means AXFR is open, 'Transfer failed'/REFUSED means it is denied.
dig axfr <DOMAIN> @<NAMESERVER>
# Equivalent AXFR attempt using host(1) as an alternative client.
host -t axfr <DOMAIN> <NAMESERVER>
# Automatically discovers the nameservers and attempts AXFR against each, reporting any that succeed.
dnsrecon -d <DOMAIN> -t axfr
# Attempts zone transfer and, if refused, falls back to resolver-based subdomain discovery.
fierce --domain <DOMAIN>
```

## Detection & OPSEC

Low volume but conspicuous. A single AXFR is one TCP/53 request per nameserver, yet AXFR requests from non-secondary IPs are abnormal and are recorded by DNS query logging (e.g. BIND query/transfer logs) and can trigger IDS signatures for zone-transfer attempts. Most correctly configured servers simply return REFUSED, which is itself logged. Because the request is tiny and targeted, it is far quieter than brute forcing, but it is not invisible and should be run only within authorized scope.

## Remediation

Restrict zone transfers to explicitly authorized secondary nameservers by IP (BIND 'allow-transfer { <secondaries>; };', Windows DNS 'Only to servers listed on the Name Servers tab') and deny all others by default. Authenticate transfers with TSIG keys rather than relying on IP ACLs alone. Place authoritative servers behind network controls that block TCP/53 AXFR from untrusted sources, log and alert on AXFR attempts from unexpected IPs, and use hidden-primary architectures so the writable master is never internet-reachable.

## References

- https://attack.mitre.org/techniques/T1590/002/
- https://book.hacktricks.xyz/network-services-pentesting/pentesting-dns
- https://datatracker.ietf.org/doc/html/rfc5936

