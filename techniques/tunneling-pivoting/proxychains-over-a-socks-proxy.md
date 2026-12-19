---
id: PIV-PROXYCHAINS-SOCKS
title: "Proxychains over a SOCKS Proxy"
category: tunneling-pivoting
attack: ["T1090.001", "T1090.003"]
platforms: ["linux", "macos", "network"]
tags: ["proxychains", "socks", "nmap", "proxy"]
tools: ["proxychains-ng", "nmap"]
risk: medium
---
# Proxychains over a SOCKS Proxy

> **ATT&CK:** T1090.001, T1090.003 · **Category:** Tunneling & Pivoting · **Platforms:** linux, macos, network · **OPSEC risk:** medium

## Overview

Proxychains-ng hooks a program's libc network calls and forces its TCP connections through one or more SOCKS/HTTP proxies - typically the SOCKS listener you created with ssh -D or chisel. It is the glue that lets non-proxy-aware tools (nmap, nxc/CrackMapExec, evil-winrm, xfreerdp) operate through a pivot. You chain multiple proxies for multi-hop routing when you must traverse several segments to reach the target.

## Commands

```bash
# Config lives in /etc/proxychains4.conf (or ~/.proxychains/proxychains.conf); add e.g. 'socks5 127.0.0.1 1080' under [ProxyList] to point at your ssh -D / chisel listener.
grep -n socks /etc/proxychains4.conf
# Scan through the proxy - must be a TCP connect scan (-sT); SYN scans (-sS) do not work over SOCKS.
proxychains4 nmap -sT -Pn -n -p <PORTS> <TARGET>
# -q (quiet) suppresses per-connection noise while pivoting nxc/CrackMapExec enumeration through the proxy.
proxychains4 -q netexec smb <TARGET_SUBNET>
# RDP to an internal host via the proxy.
proxychains4 xfreerdp /v:<TARGET> /u:<USER>
# WinRM to an internal Windows host; set dynamic_chain in the config to chain several proxies for multi-hop (T1090.003).
proxychains4 evil-winrm -i <TARGET> -u <USER> -p <PASS>
```

## Detection & OPSEC

Proxychains runs entirely on the attacker host, so it leaves no telemetry on the target by itself - but the traffic it generates surfaces on the internal network sourced from the pivot, where defenders see lateral/scan behavior. Because only full TCP connect handshakes traverse SOCKS, scans are noisier than SYN scans and trip Suricata/Snort port-scan rules; sequential connections to many hosts/ports produce an obvious scan signature. DNS handling matters: proxy_dns routes name resolution through the chain, and misconfiguration can leak internal lookups or the attacker's real resolver.

## Remediation

This is defended at the network, not the endpoint: tune IDS/NDR to detect one-host-to-many connection and port-scan patterns originating from a pivot, and enforce microsegmentation and NAC so a pivot cannot sweep the estate. The practical control is to prevent the upstream SOCKS proxy from existing - apply the SSH forwarding and chisel/ligolo detections and egress filtering that stop ssh -D and reverse tunnels. Harden and closely monitor any host that can route between segments, and baseline normal east-west traffic so scan bursts stand out.

## References

- https://attack.mitre.org/techniques/T1090/001/
- https://github.com/rofl0r/proxychains-ng
- https://book.hacktricks.xyz/generic-methodologies-and-resources/tunneling-and-port-forwarding

