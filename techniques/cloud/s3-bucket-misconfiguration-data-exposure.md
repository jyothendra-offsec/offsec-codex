---
id: CLOUD-S3-MISCONFIG
title: "S3 Bucket Misconfiguration & Data Exposure"
category: cloud
attack: ["T1530", "T1619", "T1526"]
platforms: ["cloud"]
tags: ["aws", "s3", "misconfiguration", "exfiltration"]
tools: ["aws-cli", "s3scanner"]
risk: medium
---
# S3 Bucket Misconfiguration & Data Exposure

> **ATT&CK:** T1530, T1619, T1526 · **Category:** Cloud · **Platforms:** cloud · **OPSEC risk:** medium

## Overview

S3 buckets are a perennial source of data exposure: public ACLs, over-broad bucket policies, world-writable buckets and predictable names. On an engagement you enumerate buckets tied to the target, test anonymous and authenticated access, read ACLs/policies to understand who can do what, and (with authorization) pull sample data to prove impact. Writable buckets are a high-impact finding because they can allow tampering of hosted assets, so proving write access with a harmless marker file is a standard impact demonstration.

## Commands

```bash
# List objects anonymously to test for public read (no credentials sent)
aws s3 ls s3://<BUCKET> --no-sign-request
# Read the ACL to spot AllUsers / AuthenticatedUsers grants
aws s3api get-bucket-acl --bucket <BUCKET> --no-sign-request
# Retrieve the bucket policy to review principals, actions and conditions
aws s3api get-bucket-policy --bucket <BUCKET> --query Policy --output text
# Enumerate bucket existence and read/write permissions at scale (sa7mon/S3Scanner)
s3scanner scan --bucket <BUCKET>
# Bulk-download a readable bucket to prove data exposure
aws s3 sync s3://<BUCKET> ./loot --no-sign-request
# Harmless proof-of-concept write test for a world-writable bucket (marker file only)
echo poc > poc.txt && aws s3 cp poc.txt s3://<BUCKET>/poc.txt --no-sign-request
# Enumerate object versions to recover old or soft-deleted sensitive objects
aws s3api list-object-versions --bucket <BUCKET>
```

## Detection & OPSEC

Bucket/object discovery (ListBucket, GetBucketAcl, GetBucketPolicy) are S3 management events in CloudTrail. Critically, object-level GetObject/PutObject are NOT logged unless S3 Data Events (CloudTrail) or server access logging are explicitly enabled on the bucket — so anonymous reads against a bucket with no data-event logging can be nearly invisible, which is why discovery/read is often low-noise. However, a sudden large s3 sync shows up in S3 Server Access Logs and CloudWatch request/BytesDownloaded metrics, and GuardDuty S3 Protection flags Discovery:S3/AnomalousBehavior, Exfiltration:S3/AnomalousBehavior and Policy:S3/AccountBlockPublicAccessDisabled. Anonymous (--no-sign-request) activity appears with no userIdentity principal, which itself is an anomaly worth alerting on.

## Remediation

Enable S3 Block Public Access at the account level and on every bucket; use bucket policies with explicit principals/conditions and enforce Bucket Owner Enforced (ACLs disabled). Turn on CloudTrail S3 Data Events (or server access logging) so object reads/writes are recorded, and turn on GuardDuty S3 Protection. Enable default encryption (SSE-KMS) and versioning, run IAM Access Analyzer for S3 to surface externally-shared buckets, and monitor for PutBucketPolicy/PutBucketAcl changes and anonymous-principal access via EventBridge.

## References

- https://attack.mitre.org/techniques/T1530/
- https://cloud.hacktricks.wiki/en/pentesting-cloud/aws-security/aws-services/aws-s3-athena-and-glacier-enum.html
- https://github.com/sa7mon/S3Scanner

