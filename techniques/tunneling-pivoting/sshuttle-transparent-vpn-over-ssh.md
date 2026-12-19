---
id: PIV-SSHUTTLE
title: "sshuttle Transparent VPN-over-SSH"
category: tunneling-pivoting
attack: ["T1572", "T1021.004", "T1090.001"]
platforms: ["linux", "macos", "network"]
tags: ["sshuttle", "ssh", "vpn", "transparent-proxy"]
tools: ["sshuttle"]
risk: medium
---
# sshuttle Transparent VPN-over-SSH

> **ATT&CK:** T1572, T1021.004, T1090.001 · **Category:** Tunneling & Pivoting · **Platforms:** linux, macos, network · **OPSEC risk:** medium

## Overview

sshuttle is a 'poor man's VPN' that builds a transparent proxy over an ordinary SSH session: you point it at a pivot you can SSH to and at the subnets you want, and it rewrites local routing (iptables/pf) so all TCP - and optionally DNS - transparently flows through the pivot. Unlike proxychains it needs no SOCKS listener and no proxychains wrapper on each command, so tools work unmodified. It only requires SSH access plus a Python interpreter on the pivot, which makes it a fast, low-footprint choice on Linux targets.

## Commands

```bash
# Transparently route traffic to TARGET_SUBNET through the pivot over SSH - no proxychains needed.
sshuttle -r <USER>@<PIVOT> <TARGET_SUBNET>
# Tunnel all RFC1918 ranges in one shot.
sshuttle -r <USER>@<PIVOT> 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16
# Also route DNS through the tunnel so internal hostnames resolve via the target's resolver.
sshuttle -r <USER>@<PIVOT> <TARGET_SUBNET> --dns
# Use a custom SSH port and exclude a host/route (e.g. your own management IP) from the tunnel.
sshuttle -r <USER>@<PIVOT>:<SSHPORT> <TARGET_SUBNET> -x <EXCLUDE_IP>
# Supply a key-based SSH command for unattended/keyed auth.
sshuttle -r <USER>@<PIVOT> <TARGET_SUBNET> --ssh-cmd 'ssh -i <KEYFILE>'
```

## Detection & OPSEC

sshuttle rides a normal SSH session (T1021.004), so sshd auth logs (auth.log/secure, 'Accepted ...') record the login to the pivot. It uploads and runs a small Python helper on the pivot, so process telemetry shows python spawned by the sshd session, and the pivot then shows heavy outbound connection fan-out to the target subnet. It adds no listening port beyond SSH and performs route rewriting on the *attacker's* box (iptables/pf), making it quieter on the wire than chisel/ligolo - the main tells are the long-lived SSH session plus the python-plus-fan-out behavior on the pivot.

## Remediation

Apply SSH egress controls and, on hosts that don't need it, disable TCP forwarding and constrain sessions with ForceCommand / Match blocks; restricting interactive shells and removing/limiting Python on bastions blunts sshuttle specifically since it needs a remote interpreter. Set sshd LogLevel VERBOSE, enforce key-based auth with MFA, and alert on SSH sessions that spawn python followed by large outbound connection fan-out from one host. Segment the network so a single reachable pivot cannot route to everything, and baseline east-west flows so the sudden subnet-wide reach stands out.

## References

- https://attack.mitre.org/techniques/T1021/004/
- https://sshuttle.readthedocs.io/en/stable/
- https://attack.mitre.org/techniques/T1572/

