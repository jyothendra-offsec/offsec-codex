---
id: RECON-SNMP-ENUM
title: "SNMP Enumeration and Community String Brute Force"
category: reconnaissance
attack: ["T1046", "T1590", "T1592"]
platforms: ["network", "linux", "windows"]
tags: ["snmp", "udp-161", "community-strings", "network-devices"]
tools: ["onesixtyone", "snmpwalk", "snmp-check", "nmap", "braa"]
risk: medium
---
# SNMP Enumeration and Community String Brute Force

> **ATT&CK:** T1046, T1590, T1592 · **Category:** Reconnaissance · **Platforms:** network, linux, windows · **OPSEC risk:** medium

## Overview

SNMP (UDP/161) on routers, switches, printers, servers and IoT devices often runs with default community strings such as 'public' (read) and 'private' (read-write), and SNMPv1/v2c sends them in cleartext. Enumeration walks the MIB tree to extract hostnames, interfaces, routing and ARP tables, running processes, installed software, listening ports, and on Windows via LANMAN MIBs even local user accounts and shares. It is a high-value, low-effort source of internal topology and credentials-adjacent data.

## Commands

```bash
# Fast UDP sweep to discover which hosts answer and with which community strings before deeper enumeration.
onesixtyone -c <COMMUNITY_WORDLIST> -i <TARGETS_FILE>
# Identify SNMP, brute common community strings, and pull the system description in one pass.
nmap -sU -p 161 --script snmp-info,snmp-brute,snmp-sysdescr <TARGET>
# Walk the entire MIB tree with the discovered community string; dumps interfaces, routes, processes and more.
snmpwalk -v2c -c public <TARGET>
# Enumerate Windows local user accounts (LANMAN-MIB svUserTable OID); 1.3.6.1.2.1.25.4.2.1.2 = running processes, 1.3.6.1.2.1.25.6.3.1.2 = installed software.
snmpwalk -v2c -c public <TARGET> 1.3.6.1.4.1.77.1.2.25
# Human-readable consolidated report of system, network, users, processes and storage.
snmp-check -c public <TARGET>
# High-speed bulk MIB querying across many OIDs/hosts when snmpwalk is too slow for large scopes.
braa <COMMUNITY>@<TARGET>:.1.3.6.*
```

## Detection & OPSEC

Moderately noisy and active. SNMP agents and network management platforms (SolarWinds, PRTG, LibreNMS) log GET/GETNEXT/GETBULK requests and especially authentication failures from unknown community strings; brute forcing with onesixtyone generates many failed-community events. Flow/NetFlow and firewall logs show UDP/161 from an unexpected internal source touching many devices. IDS signatures (Snort/Suricata) exist for SNMP brute force and default-community access. Because it is UDP, source spoofing is possible but responses return to the real host, so it is not covert; bulk walks of large MIBs produce sustained traffic easily correlated to one host.

## Remediation

Disable SNMP where unused; otherwise migrate to SNMPv3 with authPriv (SHA/AES) so credentials and payloads are authenticated and encrypted. Remove all default/guessable community strings and never expose SNMP to untrusted networks. Restrict agents to specific NMS management IPs via ACLs and bind to management VLANs only; block UDP/161-162 at network and host firewalls from client subnets. Apply read-only views that expose the minimum MIBs, and monitor for failed-community and anomalous bulk-walk activity.

## References

- https://attack.mitre.org/techniques/T1046/
- https://book.hacktricks.xyz/network-services-pentesting/pentesting-snmp
- https://www.cisecurity.org/controls

