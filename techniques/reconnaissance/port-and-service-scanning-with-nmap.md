---
id: RECON-NMAP-PORTSCAN
title: "Port and Service Scanning with Nmap"
category: reconnaissance
attack: ["T1595.001", "T1595.002", "T1046"]
platforms: ["network", "any"]
tags: ["nmap", "masscan", "port-scanning", "service-detection"]
tools: ["nmap", "masscan", "rustscan", "naabu"]
risk: high
---
# Port and Service Scanning with Nmap

> **ATT&CK:** T1595.001, T1595.002, T1046 · **Category:** Reconnaissance · **Platforms:** network, any · **OPSEC risk:** high

## Overview

Port and service scanning identifies which TCP/UDP ports are open on a host and what software and versions listen there, driving the rest of the engagement. Nmap is the standard for accurate service/version detection and NSE scripting; mass scanners (masscan, rustscan, naabu) are used for fast first-pass discovery across large ranges before Nmap confirms services. This is active and inherently noisy.

## Commands

```bash
# SYN (half-open) scan of all 65535 TCP ports; save all output formats. Requires root/CAP_NET_RAW.
nmap -sS -p- --min-rate 1000 -oA tcp_all <TARGET>
# Run default NSE scripts and version detection against confirmed-open ports.
nmap -sC -sV -p 22,80,443 -oA svc <TARGET>
# UDP scan of the 100 most common ports (slow; UDP is often overlooked).
nmap -sU --top-ports 100 -oA udp <TARGET>
# Skip host discovery (treat host as up) and show only open ports — useful when ICMP is filtered.
nmap -Pn -sS -p- --open <TARGET>
# Very fast asynchronous sweep of all ports; feed results into Nmap for service detection.
masscan -p1-65535 <TARGET> --rate 10000 -oL masscan.txt
# Rapid port discovery that pipes open ports straight into Nmap (flags after -- are passed to Nmap).
rustscan -a <TARGET> --ulimit 5000 -- -sC -sV
# Run the NSE 'vuln' script category against web ports (noisy, sends exploit-style probes).
nmap --script vuln -p 80,443 <TARGET>
```

## Detection & OPSEC

Scanning generates large numbers of connection attempts/SYN packets across many ports from a single source. IDS/IPS (Suricata, Snort, Zeek) readily flag vertical (many ports, one host) and horizontal (one port, many hosts) scans, and perimeter firewalls log the denied connections. SYN scans leave half-open connections, while -sV and NSE scripts complete handshakes and send protocol probes that land in application logs (e.g., web access logs with odd requests/User-Agents). masscan and rustscan at high rates are extremely loud; aggressive timing (-T4/-T5) increases detectability. A SOC typically sees scan-detection alerts, connection floods, and sequential port touches from one IP. Decoys (-D), source-port spoofing (--source-port), and slow timing reduce but do not eliminate the signal, and spoofed decoys do not work for scans needing a full handshake.

## Remediation

Deploy IDS/IPS with port-scan detection rules (Suricata/Snort scan signatures, Zeek scan detection) and tune the SIEM to correlate many-ports-one-source and one-port-many-hosts patterns. DROP rather than REJECT unsolicited packets at the perimeter so scanners get less information and slow down. Minimize exposed surface: close unused ports, use host-based firewalls, and place management/services behind VPN or zero-trust access. Deploy tarpits/honeypots (e.g., portspoof, endlessh) to waste scanner time and raise high-fidelity alerts. Review firewall and web logs for scanner User-Agents and NSE fingerprints.

## References

- https://attack.mitre.org/techniques/T1595/001/
- https://nmap.org/book/man.html
- https://book.hacktricks.xyz/generic-methodologies-and-resources/pentesting-network

