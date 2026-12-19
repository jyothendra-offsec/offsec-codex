---
id: DISC-AD-SITAWARE
title: "Active Directory Situational Awareness"
category: discovery
attack: ["T1087.002", "T1069.002", "T1482", "T1018", "T1615"]
platforms: ["ad", "windows"]
tags: ["bloodhound", "ldap", "powerview", "kerberos", "gpo"]
tools: ["bloodhound", "netexec", "powerview", "ldapsearch"]
risk: medium
---
# Active Directory Situational Awareness

> **ATT&CK:** T1087.002, T1069.002, T1482, T1018, T1615 · **Category:** Discovery · **Platforms:** ad, windows · **OPSEC risk:** medium

## Overview

With any valid domain credential you can read most of Active Directory over LDAP: users, groups, computers, ACLs, GPOs, SPNs and trusts. Collecting this into a BloodHound graph exposes privilege-escalation and lateral-movement paths to Domain Admin. This is the backbone of every internal AD engagement — one low-priv user is usually enough.

## Commands

```bash
# Enumerate all domain users over LDAP (add --password-not-required, --admin-count for filters).
nxc ldap <DC_IP> -u <USER> -p '<PASS>' --users
# Agentless BloodHound collection from Linux — builds the full attack-path graph.
bloodhound-python -d <DOMAIN> -u <USER> -p '<PASS>' -c All -ns <DC_IP> --zip
# Windows BloodHound collector: sessions, ACLs, trusts, group membership.
.\SharpHound.exe -c All --zipfilename <DOMAIN>
# PowerView: find Kerberoastable service accounts (users with an SPN set).
Get-DomainUser -SPN | Select-Object samaccountname
# PowerView: recursively enumerate members of a privileged group.
Get-DomainGroupMember 'Domain Admins' -Recurse
# PowerView: enumerate Group Policy Objects and their SYSVOL paths (T1615) — review for GPP creds and over-broad policy scope.
Get-DomainGPO | Select-Object displayname,gpcfilesyspath
# Raw LDAP user enumeration with no tooling on the host.
ldapsearch -x -H ldap://<DC_IP> -D '<USER>@<DOMAIN>' -w '<PASS>' -b 'DC=<dc>,DC=<dc>' '(objectClass=user)' sAMAccountName
# Enumerate domain and forest trust relationships for cross-domain paths.
nltest /domain_trusts /all_trusts
```

## Detection & OPSEC

LDAP recon is comparatively quiet, but it is exactly what Microsoft Defender for Identity (formerly ATA) baselines and alerts on. Enabling 'Audit Directory Service Access' surfaces event 4662 (operation on an object), and the 1644 field-engineering/expensive-LDAP diagnostic logging catches anomalous or costly filters such as (servicePrincipalName=*). SharpHound/bloodhound-python with session collection (-c All / HasSession) touches many hosts and produces fan-out SMB/RPC and type-3 logons (4624) across the estate — the loudest part of collection. The LDAP filters themselves are well-known BloodHound/PowerView signatures, and honeytoken accounts (unused, SPN set) are a high-fidelity trap: any enumeration or roasting of them should alarm.

## Remediation

Deploy Microsoft Defender for Identity (or equivalent) on domain controllers to baseline and alert on reconnaissance LDAP and host-enumeration patterns. Adopt a tiered administration model and minimise privileged-group membership so the BloodHound graph has few, short attack paths — run BloodHound yourself and remediate the shortest ones. Seed honeytoken accounts/SPNs and alert on any interaction. Enable AD query auditing (1644/4662) and alert on expensive or unusual filters. Reduce standing access with JIT/PAM, remove unnecessary SPNs, and put long random passwords or gMSA on service accounts to blunt the Kerberoast paths this recon reveals.

## References

- https://attack.mitre.org/techniques/T1087/002/
- https://bloodhound.readthedocs.io/en/latest/
- https://attack.mitre.org/techniques/T1482/

