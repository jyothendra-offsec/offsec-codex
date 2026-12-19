---
id: CLOUD-AZURE-ENTRA-ENUM
title: "Azure AD / Entra ID Enumeration"
category: cloud
attack: ["T1087.004", "T1069.003", "T1526"]
platforms: ["cloud", "ad"]
tags: ["azure", "entra", "enumeration", "bloodhound"]
tools: ["az-cli", "roadtools", "azurehound", "aadinternals", "o365spray"]
risk: medium
---
# Azure AD / Entra ID Enumeration

> **ATT&CK:** T1087.004, T1069.003, T1526 · **Category:** Cloud · **Platforms:** cloud, ad · **OPSEC risk:** medium

## Overview

Entra ID (formerly Azure AD) is the identity plane for Microsoft 365 and Azure. Enumeration ranges from fully unauthenticated (tenant ID, federation/realm info, valid-user discovery via login endpoints) to authenticated directory dumps of users, groups, roles, service principals, app registrations and their permissions. The goal is to map identities and privileged roles (Global Admin, Privileged Role Admin) and feed the graph into BloodHound to find attack paths.

## Commands

```bash
# AADInternals unauthenticated recon: tenant ID, brand, federation, MDI and verified domains
Invoke-AADIntReconAsOutsider -DomainName <DOMAIN>
# Unauthenticated valid-user enumeration against the O365/Entra login endpoints
o365spray --enum -U <USERLIST> --domain <DOMAIN>
# Authenticate and confirm the current user context
az login && az ad signed-in-user show
# Enumerate directory users (requires directory read)
az ad user list --query '[].{u:userPrincipalName,n:displayName}' -o table
# Enumerate groups and service principals
az ad group list -o table && az ad sp list --all -o table
# ROADtools dumps the whole tenant into a local DB and serves a browsable UI
roadrecon auth -u <USER>@<DOMAIN> -p <PASSWORD> && roadrecon gather && roadrecon gui
# Collect Entra/Azure objects for BloodHound attack-path analysis
azurehound -u <USER>@<DOMAIN> -p <PASSWORD> list --tenant <DOMAIN> -o output.json
```

## Detection & OPSEC

Unauthenticated recon (AADInternals, o365spray) hits public endpoints (login.microsoftonline.com, getuserrealm.srf, autodiscover) and typically does NOT appear in the target tenant's sign-in logs — low noise, though user-enumeration bursts can be rate-limited and password spraying that follows is highly logged. Authenticated enumeration via Graph (az, ROADtools gather, AzureHound) generates large volumes of Microsoft Graph calls visible in Entra Audit logs, MSGraphActivityLogs and sign-in logs; Microsoft Defender for Cloud Apps / Entra ID Protection flag anomalous enumeration and unfamiliar-sign-in-properties risk. AzureHound/ROADtools pulling the entire directory in minutes is an anomalous-volume signal. Overall medium risk: unauthenticated is quiet, bulk authenticated collection is not.

## Remediation

Restrict directory read for guests and members where possible (Entra ID 'Restrict access to Azure AD administration portal' and 'Guest user access restrictions'); disable or limit unauthenticated discovery exposure where feasible. Enforce Conditional Access with MFA and block legacy authentication to blunt the spraying that follows enumeration, and enable Entra ID Protection risk policies. Ship sign-in, audit and MSGraphActivityLogs to Sentinel/Defender and alert on bulk directory reads, enumeration from a single principal, and known tool user-agents. Use PIM for just-in-time privileged roles so standing Global Admins are minimized.

## References

- https://attack.mitre.org/techniques/T1087/004/
- https://github.com/dirkjanm/ROADtools
- https://aadinternals.com/aadinternals/

