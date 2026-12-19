---
id: IA-DEFAULT-CREDENTIALS
title: "Default and Weak Credentials"
category: initial-access
attack: ["T1078.001", "T1078"]
platforms: ["network", "web", "windows"]
tags: ["default-creds", "snmp", "ssh", "web-panels"]
tools: ["hydra", "netexec", "nmap", "changeme"]
risk: low
---
# Default and Weak Credentials

> **ATT&CK:** T1078.001, T1078 · **Category:** Initial Access · **Platforms:** network, web, windows · **OPSEC risk:** low

## Overview

Appliances, databases, IoT/OT devices, management consoles, and CMS installs frequently ship with well-known default or vendor credentials (admin/admin, root/toor, the SNMP community 'public') that are never changed. Testing these against discovered services is one of the lowest-effort, highest-yield initial-access paths and is usually the first thing to check after a port scan, before any brute forcing.

## Commands

```bash
# NSE probes common web panels (routers, Tomcat, printers) for known default logins.
nmap -p 80,443 --script http-default-accounts <TARGET>
# Scanner that checks hundreds of default-credential sets across web, SSH, SNMP, and database services; target is positional. Narrow with --protocols <proto> if needed.
changeme <TARGET>
# -C uses a colon-separated login:pass combo list to test default pairs; swap the filename and the ssh:// scheme to match the target service (ftp/mysql/http-get/etc.).
hydra -C /usr/share/seclists/Passwords/Default-Credentials/ssh-betterdefaultpasslist.txt ssh://<TARGET>
# Test blank/guest and common default credentials over SMB.
netexec smb <TARGET> -u administrator -p ''
# Try the default SNMP community 'public' to read device config; onesixtyone -c communities.txt <TARGET> sprays community strings.
snmpwalk -v2c -c public <TARGET>
```

## Detection & OPSEC

Default-credential logins that succeed look identical to legitimate admin logins, so the main signal is in the failures and the source. Each failed attempt hits the device/app auth log (SSH /var/log/auth.log, web app logs, Windows Event ID 4625, appliance syslog); combo-list tools like hydra and changeme produce rapid sequential failures from one IP that stand out. A successful default login typically arrives from an unexpected source IP at an odd hour, so correlating 'first-ever admin login from a new geo/IP' is the reliable detection. SNMP 'public' reads are quiet but visible in device logs and netflow to UDP 161. Throttle attempts and try only the single most-likely default per device to stay quiet.

## Remediation

Change every default credential at provisioning and enforce it with a hardening baseline (CIS Benchmarks) validated by configuration scanning; maintain a credential inventory so nothing reaches production with factory defaults. Disable or rename built-in accounts where possible, require unique strong passwords (ideally per-device via a vault), and restrict management interfaces to a dedicated admin VLAN or VPN. For SNMP, disable v1/v2c 'public/private' and move to SNMPv3 with authentication and encryption. Alert on successful admin logins from new sources and on default-community SNMP queries.

## References

- https://attack.mitre.org/techniques/T1078/001/
- https://github.com/ztgrace/changeme
- https://github.com/danielmiessler/SecLists

