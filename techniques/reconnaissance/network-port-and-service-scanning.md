---
id: RECON-PORT-SCAN
title: "Network Port and Service Scanning"
category: reconnaissance
attack: ["T1046", "T1595.001"]
platforms: ["network"]
tags: ["port-scan", "service-detection", "nmap", "masscan", "network-recon"]
tools: ["nmap", "masscan", "rustscan"]
risk: medium
---
# Network Port and Service Scanning

> **ATT&CK:** T1046, T1595.001 · **Category:** Reconnaissance · **Platforms:** network · **OPSEC risk:** medium

## Overview

Port and service scanning identifies live hosts, open TCP/UDP ports, and the services, versions and configurations behind them. It is the core of active network reconnaissance: results drive vulnerability research, service-specific enumeration, and exploitation planning. A typical workflow uses a fast scanner (masscan/rustscan) to find open ports across a range, then nmap for accurate service/version detection and default-script scanning against the discovered ports.

## Commands

```bash
# SYN scan of all 65535 TCP ports at a steady rate; -oA saves normal/greppable/XML output for later parsing.
nmap -sS -p- --min-rate 1000 -T4 -oA <OUT> <TARGET>
# Service/version detection plus default NSE scripts against only the ports found open in the fast pass.
nmap -sV -sC -p <PORTS> -oA <OUT> <TARGET>
# UDP scan of the 100 most common UDP ports (DNS/SNMP/NTP/etc.); UDP is slow, so scope it tightly.
nmap -sU --top-ports 100 <TARGET>
# Asynchronous stateless scan of large ranges at high packet rates; feed the open ports into nmap for accurate fingerprinting.
masscan -p1-65535 <TARGET_RANGE> --rate 10000 -oL <OUT>
# Fast open-port discovery that pipes results straight into nmap; everything after '--' is passed verbatim to nmap.
rustscan -a <TARGET> -- -sV -sC
# -Pn skips host discovery for hosts that drop ICMP; useful behind firewalls that block ping.
nmap -Pn -sV --version-intensity 5 -p <PORTS> <TARGET>
```

## Detection & OPSEC

Highly active and among the noisiest recon activities. SYN sweeps, full-port scans and high-rate masscan generate large volumes of connection attempts that perimeter firewalls, NetFlow, and IDS/IPS (Snort/Suricata ship port-scan preprocessors) detect and often rate-limit or block; aggressive timing (-T4/-T5, --min-rate, high masscan rates) trips threshold-based alerts quickly. To lower the signature, slow timing (-T1/-T2), randomize host order (--randomize-hosts), reduce port sets, spread scanning across time and source IPs, and prefer version scans only on confirmed-open ports. Treat scanning as inherently detectable and stay within authorized windows/scope.

## Remediation

Operate a default-deny perimeter and host firewalls exposing only required ports; segment networks so a scanner cannot reach broad ranges. Deploy IDS/IPS with port-scan detection and SIEM correlation on connection-rate and distinct-port-per-source anomalies, and alert on scans of sensitive segments. Use rate limiting, and consider tarpits/honeypots to slow and flag scanning. Keep an accurate service inventory, disable unused services, and ensure management interfaces sit behind VPN/zero-trust rather than the open network.

## References

- https://attack.mitre.org/techniques/T1046/
- https://nmap.org/book/man.html
- https://book.hacktricks.xyz/generic-methodologies-and-resources/pentesting-network

