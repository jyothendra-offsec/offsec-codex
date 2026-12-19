---
id: DISC-K8S-CONTAINER
title: "Kubernetes & Container Discovery from a Compromised Pod"
category: discovery
attack: ["T1613", "T1526"]
platforms: ["container", "cloud", "linux"]
tags: ["kubernetes", "container", "rbac", "kubelet", "service-account"]
tools: ["kubectl", "kube-hunter", "amicontained", "curl"]
risk: medium
---
# Kubernetes & Container Discovery from a Compromised Pod

> **ATT&CK:** T1613, T1526 · **Category:** Discovery · **Platforms:** container, cloud, linux · **OPSEC risk:** medium

## Overview

After landing in a container, enumerate the orchestration layer: confirm you are in a pod, locate the mounted service-account token, and map what that identity can do against the Kubernetes API. Listing pods, secrets, service accounts and nodes, plus probing the kubelet API, reveals cluster-wide blast radius, over-permissioned RBAC and reachable workloads for lateral movement and potential container escape. This is the core discovery step on any container/Kubernetes engagement and frequently uncovers wildcard RBAC or readable secrets.

## Commands

```bash
# Confirm you are inside a pod and locate the mounted service-account token, CA cert and namespace.
env | grep -i KUBERNETES; ls -la /var/run/secrets/kubernetes.io/serviceaccount/
# Enumerate exactly what verbs/resources the current identity (or pod service account) is authorised for.
kubectl auth can-i --list
# Inventory workloads, secrets and nodes across all namespaces where RBAC permits.
kubectl get pods,secrets,serviceaccounts,nodes -A -o wide
# Query the API server directly with the pod's service-account token when kubectl is absent.
TOKEN=$(cat /var/run/secrets/kubernetes.io/serviceaccount/token); curl -sk -H "Authorization: Bearer $TOKEN" https://kubernetes.default.svc/api/v1/namespaces/<NS>/pods
# Read the kubelet API (often anonymous-auth on :10250) to list pods and containers scheduled on a node.
curl -sk https://<NODE>:10250/pods
# Automated discovery and classification of the cluster's exposed attack surface.
kube-hunter --remote <TARGET>
# Introspect the container's capabilities, namespaces and seccomp profile to gauge the escape surface.
amicontained
```

## Detection & OPSEC

Every kubectl/API request is recorded by the kube-apiserver audit log (when enabled) with the user/service-account, verb, resource and source IP; `auth can-i --list`, broad `get ... -A`, and secret reads are high-signal, as are anonymous kubelet :10250 requests and bursts of 401/403. kube-hunter is deliberately noisy active probing. On managed clusters (EKS/GKE/AKS) the control-plane calls also appear in CloudTrail / Cloud Audit Logs. Reading the mounted token on disk is local-only and invisible to the API server until the token is used; runtime sensors such as Falco detect curl/kubectl spawned inside a container and access to the service-account path.

## Remediation

Enable kube-apiserver audit logging and ship it to a SIEM. Enforce least-privilege RBAC (no wildcard verbs/resources, no cluster-wide secret read for application service accounts) and set automountServiceAccountToken: false where the token is unused, preferring short-lived bound/projected tokens. Harden the kubelet (--anonymous-auth=false, --authorization-mode=Webhook) and firewall port 10250. Apply NetworkPolicies and the restricted Pod Security admission standard to limit breakout, deploy runtime detection (Falco/EDR), and alert on `can-i --list`, cross-namespace secret access and anonymous kubelet reads.

## References

- https://attack.mitre.org/techniques/T1613/
- https://kubernetes.io/docs/reference/access-authn-authz/rbac/
- https://github.com/aquasecurity/kube-hunter

