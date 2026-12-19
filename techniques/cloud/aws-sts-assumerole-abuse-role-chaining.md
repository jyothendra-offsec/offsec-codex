---
id: CLOUD-AWS-ASSUMEROLE-ABUSE
title: "AWS STS AssumeRole Abuse & Role Chaining"
category: cloud
attack: ["T1550.001", "T1078.004", "T1548.005"]
platforms: ["cloud"]
tags: ["aws", "sts", "assumerole", "lateral-movement"]
tools: ["aws-cli", "pacu", "cloudfox"]
risk: medium
---
# AWS STS AssumeRole Abuse & Role Chaining

> **ATT&CK:** T1550.001, T1078.004, T1548.005 · **Category:** Cloud · **Platforms:** cloud · **OPSEC risk:** medium

## Overview

sts:AssumeRole is the backbone of AWS lateral movement and privilege escalation. If a role's trust policy allows your principal (or is overly broad, e.g. trusting a whole account or a wildcard), you can mint short-lived credentials for that role and inherit its permissions. Chaining assumptions across accounts lets you pivot through an AWS Organization, and weak or missing ExternalId conditions enable confused-deputy abuse of third-party roles.

## Commands

```bash
# Identify the current principal before enumerating assumable roles
aws sts get-caller-identity
# Review role trust policies to find roles your principal is allowed to assume
aws iam list-roles --query 'Roles[].[RoleName,AssumeRolePolicyDocument]'
# Automatically map cross-account and in-account trust relationships (BishopFox CloudFox)
cloudfox aws --profile <PROFILE> role-trusts
# Assume a role and receive temporary AccessKeyId / SecretAccessKey / SessionToken
aws sts assume-role --role-arn <ROLE_ARN> --role-session-name <SESSION>
# Load the assumed-role session for subsequent API calls
export AWS_ACCESS_KEY_ID=<AKID> AWS_SECRET_ACCESS_KEY=<SECRET> AWS_SESSION_TOKEN=<TOKEN>
# Supply ExternalId when the trust policy requires it (confused-deputy / third-party roles)
aws sts assume-role --role-arn <ROLE_ARN> --role-session-name <SESSION> --external-id <EXTERNAL_ID>
# Role chaining: pivot from one assumed role into another, across accounts
aws sts assume-role --role-arn <ROLE_B_ARN> --role-session-name <SESSION>  # run from role A's session
```

## Detection & OPSEC

Each AssumeRole is a CloudTrail event (eventSource sts.amazonaws.com, eventName AssumeRole) recording the calling principal, the target roleArn and the roleSessionName you choose — a predictable or tool-default session name (e.g. a Pacu/CloudFox default) is a tell, so set a believable one. Role chaining produces a trail of AssumeRole events and credentials carry a userIdentity.sessionContext with the source identity, so analysts can follow the chain. GuardDuty flags cross-Region/impossible-travel and anomalous role use (e.g. UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.InsideAWS and .OutsideAWS when instance-role creds are used off the instance). Assuming a role you are legitimately entitled to is low-signal; assuming unusual or cross-account roles is medium and often alerted on.

## Remediation

Scope every role trust policy to specific principals and add Conditions (aws:PrincipalOrgID, sts:ExternalId for third parties, aws:SourceIp/aws:VpcSourceIp where applicable); never trust an entire account or use Principal:"*" without conditions. Prefer IAM Identity Center and session policies to shrink effective permissions, set short MaxSessionDuration, and use SCPs to block unexpected cross-account assumption. Enable org CloudTrail + GuardDuty and alert via EventBridge on AssumeRole to sensitive roles, on role chaining, and on instance-role credentials used from an IP outside the instance.

## References

- https://attack.mitre.org/techniques/T1550/001/
- https://cloud.hacktricks.wiki/en/pentesting-cloud/aws-security/aws-privilege-escalation/aws-sts-privesc.html
- https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_create_for-user_externalid.html

