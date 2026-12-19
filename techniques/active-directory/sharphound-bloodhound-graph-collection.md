---
id: AD-BLOODHOUND-COLLECTION
title: "SharpHound / BloodHound Graph Collection"
category: active-directory
attack: ["T1087.002", "T1069.002", "T1482", "T1018"]
platforms: ["windows", "linux", "ad"]
tags: ["bloodhound", "sharphound", "ldap", "recon"]
tools: ["sharphound", "bloodhound", "bloodhound-python", "netexec"]
risk: medium
---
# SharpHound / BloodHound Graph Collection

> **ATT&CK:** T1087.002, T1069.002, T1482, T1018 · **Category:** Active Directory · **Platforms:** windows, linux, ad · **OPSEC risk:** medium

## Overview

SharpHound is the data collector for BloodHound, which models Active Directory objects (users, groups, computers, ACLs, sessions, GPOs, trusts) as a graph to reveal attack paths to high-value targets such as Domain Admins. It is almost always the first post-foothold step in an internal engagement because it turns thousands of LDAP objects into clickable privilege-escalation paths. Any authenticated domain account is enough to collect most of the graph.

## Commands

```bash
# Windows collector, full collection (groups, ACLs, trusts, sessions, local admin, loggedon).
SharpHound.exe -c All --zipfilename <OUTPUT>
# Stealthier: queries only the DC over LDAP, never touches member hosts (no SMB/RPC to workstations).
SharpHound.exe -c DCOnly --zipfilename <OUTPUT>
# Add GPO-derived local group membership; target a specific DC.
SharpHound.exe -c All,GPOLocalGroup -d <DOMAIN> --domaincontroller <DC_IP>
# Pure-Python collector, run from Linux without a domain-joined host.
bloodhound-python -u <USER> -p '<PASSWORD>' -d <DOMAIN> -dc <DC_FQDN> -ns <DC_IP> -c All
# Collect with a Kerberos ticket: point KRB5CCNAME at the ccache and pass -k (drop -p). bloodhound-python has no -no-pass flag.
KRB5CCNAME=<TGT_CCACHE> bloodhound-python -u <USER> -k -d <DOMAIN> -dc <DC_FQDN> -ns <DC_IP> -c All
# Trigger BloodHound collection through NetExec (formerly CrackMapExec).
netexec ldap <DC_IP> -u <USER> -p '<PASSWORD>' --bloodhound -c All --dns-server <DC_IP>
```

## Detection & OPSEC

Collection is bursty LDAP — a single host issuing thousands of LDAP/LDAPS queries (ANR/paged searches) to the DC in seconds. Honeypot/decoy objects (deceptive accounts with SPNs or marked high-value) that are never touched legitimately will be read by SharpHound 'All'. Session enumeration (-c Session/LoggedOn) generates SMB (port 445) and RPC (SAMR/SrvSvc/WkSsvc) connections from one source to many hosts, visible as 4624 Type 3 logons fanning out and in EDR as mass remote enumeration. Microsoft Defender for Identity ('Security principal reconnaissance (LDAP)') and many SIEM rules fire on this pattern. -c DCOnly removes the host-fan-out and is markedly quieter. The default output is a timestamped .zip of JSON.

## Remediation

Deploy Microsoft Defender for Identity / an LDAP-monitoring sensor and alert on high-volume LDAP queries and recon patterns from non-admin workstations. Plant honeytoken accounts/groups and alert on any read or authentication against them. Restrict interactive logons and limit which hosts can query sensitive attributes; enforce LDAP signing and channel binding (ADV190023). Reduce attack-path exposure the graph reveals: tier administrative accounts (Microsoft tiered admin model / PAWs), remove unnecessary nested group membership and ACLs, and clear stale sessions so credential-rich hosts are not reachable. Monitor SMB/SAMR enumeration fan-out (SrvSvc/Wkssvc) with EDR.

## References

- https://attack.mitre.org/techniques/T1087/002/
- https://bloodhound.specterops.io/
- https://book.hacktricks.xyz/windows-hardening/active-directory-methodology/bloodhound

