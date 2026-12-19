---
id: RECON-SMTP-USER-ENUM
title: "SMTP User Enumeration (VRFY / EXPN / RCPT)"
category: reconnaissance
attack: ["T1087.003", "T1589.002"]
platforms: ["network", "linux"]
tags: ["smtp", "tcp-25", "user-enumeration", "email"]
tools: ["smtp-user-enum", "nmap", "ncat", "metasploit"]
risk: medium
---
# SMTP User Enumeration (VRFY / EXPN / RCPT)

> **ATT&CK:** T1087.003, T1589.002 · **Category:** Reconnaissance · **Platforms:** network, linux · **OPSEC risk:** medium

## Overview

Misconfigured mail servers reveal whether a username or mailbox exists through the SMTP VRFY and EXPN commands or by observing differential RCPT TO responses (250/550). Enumerating valid accounts builds a verified username/email list for password spraying, phishing and credential stuffing, and confirms naming conventions. VRFY/EXPN are legacy and often disabled, but RCPT-based enumeration still works against many servers that accept-then-reject by recipient.

## Commands

```bash
# Test each name with the VRFY command; a 250/252 vs 550 difference reveals valid local users.
smtp-user-enum -M VRFY -U <USER_WORDLIST> -t <TARGET>
# RCPT TO method (most reliable today); appends @<DOMAIN> and distinguishes accepted vs rejected recipients.
smtp-user-enum -M RCPT -U <USER_WORDLIST> -D <DOMAIN> -t <TARGET>
# EXPN expands mailing-list aliases into member addresses when enabled.
smtp-user-enum -M EXPN -U <ALIAS_WORDLIST> -t <TARGET>
# Nmap NSE equivalent; convenient when already scanning and to try multiple methods automatically.
nmap -p 25 --script smtp-enum-users --script-args smtp-enum-users.methods={VRFY,RCPT} <TARGET>
# Manual confirmation: after the banner send 'HELO x', then 'VRFY <USER>' or 'MAIL FROM:<a@b.c>' + 'RCPT TO:<<USER>@<DOMAIN>>' and read the 250/550 code to verify a finding by hand.
ncat <TARGET> 25
```

## Detection & OPSEC

Active and noisy against the MTA. Postfix/Exchange/Sendmail log every connection and command; a burst of VRFY/EXPN or many RCPT TO with repeated 550 5.1.1 'user unknown' responses from one source IP is a classic enumeration signature caught by mail-gateway anti-abuse (Proofpoint, Mimecast, Exchange protection) and SIEM correlation of recipient-rejection spikes. Many servers tarpit, rate-limit, or temporarily block offending IPs after N rejected recipients, which both slows the attack and flags it. Microsoft 365/Exchange is often deliberately hardened to return uniform responses specifically to defeat this, so inconsistent timing or codes becomes the tell.

## Remediation

Disable the VRFY and EXPN commands on the MTA (Postfix: 'disable_vrfy_command = yes'; Exchange restricts by default). Configure the server to return identical responses and timing for valid and invalid recipients so RCPT TO cannot differentiate (accept-then-bounce, or reject all unknowns uniformly at the final stage). Enforce per-source connection and recipient rate limits plus tarpitting, and require authentication (SMTP AUTH over TLS) for submission. Place MTAs behind a filtering gateway, monitor for recipient-rejection spikes, and block/greylist sources that exceed thresholds.

## References

- https://attack.mitre.org/techniques/T1087/003/
- https://book.hacktricks.xyz/network-services-pentesting/pentesting-smtp
- https://pentestmonkey.net/tools/user-enumeration/smtp-user-enum

