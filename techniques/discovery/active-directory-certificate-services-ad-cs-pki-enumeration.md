---
id: DISC-ADCS-ENUM
title: "Active Directory Certificate Services (AD CS / PKI) Enumeration"
category: discovery
attack: ["T1087.002", "T1069.002"]
platforms: ["ad", "windows"]
tags: ["adcs", "pki", "certipy", "esc", "certificate-templates"]
tools: ["certipy", "certify", "certutil", "ldapsearch"]
risk: medium
---
# Active Directory Certificate Services (AD CS / PKI) Enumeration

> **ATT&CK:** T1087.002, T1069.002 · **Category:** Discovery · **Platforms:** ad, windows · **OPSEC risk:** medium

## Overview

Any authenticated domain user can enumerate Active Directory Certificate Services by reading the PKI objects published in the Configuration partition (Public Key Services): enterprise CAs, published certificate templates, enrollment rights and object security descriptors. certipy find and GhostPack Certify parse this and flag misconfigured templates (ESC1-ESC16, e.g. ENROLLEE_SUPPLIES_SUBJECT on an auth-capable template) that lead directly to domain privilege escalation. This is now a standard, high-yield step on every internal AD engagement and often exposes a path to Domain Admin from a single low-privileged account.

## Commands

```bash
# Enumerate CAs and templates over LDAP and print only the templates flagged as vulnerable (ESC categories).
certipy find -u '<USER>@<DOMAIN>' -p '<PASS>' -dc-ip <DC_IP> -stdout -vulnerable
# Full PKI inventory using an NTLM hash (pass-the-hash) instead of a password.
certipy find -u '<USER>@<DOMAIN>' -hashes <HASH> -dc-ip <DC_IP> -stdout
# Export CA/template data as BloodHound-ingestible JSON to visualise ADCS attack-path edges.
certipy find -u '<USER>@<DOMAIN>' -p '<PASS>' -dc-ip <DC_IP> -bloodhound
# GhostPack Certify from a Windows foothold: finds templates the current user can abuse.
Certify.exe find /vulnerable
# Native, tool-free enumeration of certificate templates published in the enterprise.
certutil.exe -template
# Raw LDAP listing of enterprise CA (pKIEnrollmentService) objects with no extra tooling.
ldapsearch -x -H ldap://<DC_IP> -D '<USER>@<DOMAIN>' -w '<PASS>' -b 'CN=Enrollment Services,CN=Public Key Services,CN=Services,CN=Configuration,DC=<DC1>,DC=<DC2>'
```

## Detection & OPSEC

certipy find issues authenticated LDAP binds and reads against the Configuration partition and performs an RPC/DCOM connectivity check against each CA host; the LDAP reads resemble normal directory queries and are fairly quiet, but the filters and volume are a known BloodHound/certipy signature that Microsoft Defender for Identity flags as reconnaissance. The CA-host RPC check and any web-enrollment probing are noisier. Certify and certutil run locally and leave process-execution, .NET assembly-load (Sysmon 7) and AMSI telemetry. certipy also drops .txt/.json/.zip artifacts to disk by default (use -stdout to avoid files).

## Remediation

Audit every published template and remediate the misconfigurations this recon hunts for: remove ENROLLEE_SUPPLIES_SUBJECT on templates that permit client authentication (ESC1), tighten enrollment-agent and template/CA-object write ACLs (ESC2-ESC4/ESC7), and disable NTLM or enforce EPA/HTTPS on web enrollment (ESC8), then apply the KB5014754 strong certificate-mapping enforcement. Enable CA auditing (events 4886/4887 request/issue, 4898 template loaded) and forward CA logs, monitor LDAP reads of the Public Key Services container, apply least privilege to CA management, and run certipy or PSPKIAudit yourself to find and fix vulnerable templates before an attacker does.

## References

- https://attack.mitre.org/techniques/T1087/002/
- https://github.com/ly4k/Certipy
- https://posts.specterops.io/certified-pre-owned-d95910965cd2

