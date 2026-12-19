---
id: DISC-PWPOLICY
title: "Password & Account Lockout Policy Discovery"
category: discovery
attack: ["T1201"]
platforms: ["ad", "windows", "linux"]
tags: ["password-policy", "lockout", "password-spraying", "samr"]
tools: ["netexec", "rpcclient", "enum4linux-ng", "ldapsearch"]
risk: low
---
# Password & Account Lockout Policy Discovery

> **ATT&CK:** T1201 · **Category:** Discovery · **Platforms:** ad, windows, linux · **OPSEC risk:** low

## Overview

Before any password spraying or brute-force attempt, read the domain's password and account-lockout policy so you stay under the lockout threshold and never trigger an account-lockout storm that burns the engagement. With one valid domain credential (or sometimes anonymously) you can pull minimum length, complexity, lockout threshold, observation window and lockout duration over SMB/MS-SAMR or LDAP, including fine-grained (PSO) policies that override the default. On standalone Linux/Windows hosts the equivalent is the local password-aging and complexity configuration.

## Commands

```bash
# netexec dumps the domain password and lockout policy over SMB/MS-SAMR in one call.
nxc smb <DC_IP> -u <USER> -p '<PASS>' --pass-pol
# Minimum password length and complexity (password properties) flags via MS-SAMR.
rpcclient -U '<DOMAIN>/<USER>%<PASS>' <DC_IP> -c 'getdompwinfo'
# Password policy including lockout threshold, observation window and lockout duration.
enum4linux-ng -P -u '<USER>' -p '<PASS>' <DC_IP>
# Native RSAT: default domain policy plus any fine-grained (PSO) policies that override it for specific groups.
powershell -c "Get-ADDefaultDomainPasswordPolicy; Get-ADFineGrainedPasswordPolicy -Filter *"
# Quick native read of lockout threshold, password age and length from any domain-joined host.
net accounts /domain
# Local Linux password aging and pam_pwquality complexity configuration.
cat /etc/login.defs; grep -E 'minlen|dcredit|ucredit|retry' /etc/security/pwquality.conf; chage -l <USER>
```

## Detection & OPSEC

SAMR/LSARPC domain-info queries (SamrQueryInformationDomain) and LDAP reads of the Password Settings Container are single, low-volume calls and are generally quiet, but they originate from a workstation that has no legitimate reason to query domain policy. With directory-object SACL auditing enabled they map to Security event 4662/4661 on the DC, and Microsoft Defender for Identity baselines and alerts on reconnaissance LDAP. The real OPSEC payoff is defensive-for-you: reading lockout threshold and observation window before spraying prevents the flood of 4740 (account lockout) and 4625 (failed logon) events that otherwise lights up the SOC.

## Remediation

Enforce a strong policy (long passphrases, banned-password lists via Azure AD/Entra Password Protection) and a sane lockout (e.g. 5-10 bad attempts over a 15-minute+ window) that blunts spraying without enabling a self-inflicted DoS. Monitor for 4740 and for bursts of 4625 spread across many accounts from a single source (the spraying signature this recon enables). Alert on SAMR domain-information queries and PSO LDAP reads from non-administrative hosts, and restrict anonymous enumeration (RestrictAnonymous / RestrictAnonymousSAM) so unauthenticated policy disclosure is not possible.

## References

- https://attack.mitre.org/techniques/T1201/
- https://learn.microsoft.com/en-us/windows/security/threat-protection/security-policy-settings/password-policy
- https://www.netexec.wiki/smb-protocol/enumeration/enumerate-password-policy

