---
id: DISC-CLOUD-IAM
title: "Cloud Account, IAM & Service Enumeration (Post-Authentication)"
category: discovery
attack: ["T1526", "T1087.004", "T1069.003"]
platforms: ["cloud"]
tags: ["cloud", "iam", "aws", "azure", "gcp"]
tools: ["aws-cli", "az", "gcloud", "scoutsuite", "pacu", "enumerate-iam"]
risk: medium
---
# Cloud Account, IAM & Service Enumeration (Post-Authentication)

> **ATT&CK:** T1526, T1087.004, T1069.003 · **Category:** Discovery · **Platforms:** cloud · **OPSEC risk:** medium

## Overview

With a set of valid cloud credentials (access key, Entra token or gcloud identity, e.g. harvested from a foothold) the first step is to establish who you are and what you can touch: identity, enabled services, IAM users/roles/groups and the policies bound to them. Mapping the account's identities and permissions reveals privilege-escalation paths, over-permissioned roles and reachable resources for lateral movement. This is distinct from instance-metadata (IMDS) discovery - it is authenticated control-plane enumeration across the whole account/subscription/project.

## Commands

```bash
# Confirm which IAM principal and account the current AWS credentials belong to.
aws sts get-caller-identity
# Brute-force which AWS API actions the key is permitted to call when no IAM read access is granted.
enumerate-iam --access-key <ACCESS_KEY> --secret-key <SECRET_KEY>
# Dump all users, roles, groups and attached/inline policies in one call when authorised.
aws iam get-account-authorization-details
# Azure/Entra: current identity plus every role assignment across the tenant.
az ad signed-in-user show; az role assignment list --all -o table
# GCP: enumerate accessible projects and the IAM bindings on a target project.
gcloud projects list; gcloud projects get-iam-policy <PROJECT_ID>
# ScoutSuite multi-service AWS posture and resource enumeration producing an offline HTML report.
scout aws
# Pacu identity/permission enumeration run non-interactively against the configured AWS keys.
pacu --session <NAME> --module-name iam__enum_permissions --exec
```

## Detection & OPSEC

All of this is recorded on the cloud control plane: AWS CloudTrail management events (sts:GetCallerIdentity, iam:Get*/List*, Describe*), Azure Activity and Entra audit logs, and GCP Cloud Audit Logs. Individual read calls are benign, but ScoutSuite, Prowler, Pacu and especially enumerate-iam fire a large burst of API calls from one principal/IP in a short window and generate many AccessDenied errorCodes - a strong GuardDuty / Defender for Cloud / Security Command Center behavioural signal. Using temporary role credentials without MFA, from an unusual region or ASN, is itself anomalous. Nothing touches the target hosts - every artifact is in cloud logging.

## Remediation

Enforce least privilege with permission boundaries / SCPs and deny iam:Get*/List* and broad Describe* to identities that do not need them. Require MFA and short-lived role sessions, and prefer roles over long-lived access keys with regular rotation. Enable organization-wide CloudTrail/Config, Amazon GuardDuty (IAMUser anomaly and credential-exfil findings), Azure Defender for Cloud and GCP Security Command Center. Alert on spikes of AccessDenied, on iam:GetAccountAuthorizationDetails, and on request-fingerprints of known enumeration tooling (user-agents, call patterns), and scope keys so a single leaked credential cannot enumerate the whole account.

## References

- https://attack.mitre.org/techniques/T1526/
- https://github.com/nccgroup/ScoutSuite
- https://github.com/andresriancho/enumerate-iam

