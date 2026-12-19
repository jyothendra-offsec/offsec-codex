---
id: DISC-NET-HOST
title: "Internal Network Host & Service Discovery from a Foothold"
category: discovery
attack: ["T1018", "T1046", "T1016"]
platforms: ["network", "linux", "windows"]
tags: ["nmap", "arp", "ping-sweep", "netexec"]
tools: ["nmap", "netexec", "arp", "fping"]
risk: high
---
# Internal Network Host & Service Discovery from a Foothold

> **ATT&CK:** T1018, T1046, T1016 · **Category:** Discovery · **Platforms:** network, linux, windows · **OPSEC risk:** high

## Overview

From a compromised host you map the internal network: which hosts are alive, what ports/services they expose, and how the foothold is connected. It is the prerequisite for lateral movement and target selection. Start passive (ARP cache, routes) before doing anything that sprays packets across the subnet.

## Commands

```bash
# Passive and silent: local interfaces, routes and already-known neighbours from the ARP cache.
ip -4 addr; ip route; arp -a
# Ping sweep (ICMP/ARP) to list live hosts without touching any ports.
nmap -sn <SUBNET>/24
# SYN scan of the 100 most common ports across the subnet, skipping host discovery (needs root for -sS).
nmap -Pn -sS --top-ports 100 <SUBNET>/24 -oA sweep
# Full TCP port scan plus default scripts and version detection against one host.
nmap -Pn -sC -sV -p- <TARGET>
# Fast ICMP sweep that prints only responsive hosts.
fping -a -g <SUBNET>/24 2>/dev/null
# Sweep the subnet for SMB hosts, reporting hostname, OS, domain and signing status.
nxc smb <SUBNET>/24
# Living-off-the-land ping sweep using only built-ins when no scanner is installed.
for i in $(seq 1 254); do (ping -c1 -W1 <PREFIX>.$i >/dev/null && echo <PREFIX>.$i up &); done
```

## Detection & OPSEC

Active scanning is one of the noisiest things you can do internally. nmap SYN scans produce a fan-out of connection attempts from a single source to many hosts and ports that IDS/IPS (Suricata, Snort), NDR and firewall logs are tuned to catch; half-open SYN scans leave many unacknowledged SYNs. netexec subnet sweeps add a burst of SMB connections and, when authenticated, type-3 logons (event 4624) across many hosts in seconds. Reading the ARP cache and route table (arp -a, ip route) is passive and essentially silent. Blue teams also deploy decoy hosts/ports so any contact with them is high-fidelity.

## Remediation

Segment and microsegment the network with host-based firewalls so a single foothold cannot reach the whole estate; enforce NAC/802.1x. Deploy IDS/IPS and NDR with port-scan and sweep signatures, and rate-limit or alert on one source contacting many hosts/ports in a short window. Disable unused listening services to shrink the attack surface. Seed deception (honeypot hosts and ports) and alarm on any interaction with them, since legitimate traffic never touches them.

## References

- https://attack.mitre.org/techniques/T1018/
- https://attack.mitre.org/techniques/T1046/
- https://nmap.org/book/man-host-discovery.html

