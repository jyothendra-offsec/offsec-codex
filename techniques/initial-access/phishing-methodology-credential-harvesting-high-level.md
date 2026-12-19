---
id: IA-PHISHING-CRED-HARVEST
title: "Phishing Methodology (Credential Harvesting, High Level)"
category: initial-access
attack: ["T1566", "T1566.002", "T1566.001"]
platforms: ["any", "web", "cloud"]
tags: ["phishing", "gophish", "evilginx", "social-engineering"]
tools: ["gophish", "evilginx2", "set"]
risk: high
---
# Phishing Methodology (Credential Harvesting, High Level)

> **ATT&CK:** T1566, T1566.002, T1566.001 · **Category:** Initial Access · **Platforms:** any, web, cloud · **OPSEC risk:** high

## Overview

Authorized phishing simulations measure human risk and can yield real credentials or sessions for the engagement. At a high level the methodology is: recon targets and build a plausible pretext, register and age a look-alike domain with valid TLS and correct email authentication, deliver a lure (a link to a credential-harvest portal or a benign tracked attachment), then capture submitted credentials or, with a reverse-proxy phish, the authenticated session and MFA token. No malware is authored here — the payload is a web page and an email. Run only in scope, with the phishing infrastructure registered with the client beforehand.

## Commands

```bash
# Launch the Gophish server, then build the sending profile, email template, landing page, and campaign in its admin UI; it tracks opens/clicks/submits for reporting.
./gophish
# Issue valid Let's Encrypt TLS for the phishing domain so the portal shows a padlock (defenders also hunt freshly-issued certs via CT logs).
certbot certonly --standalone -d <DOMAIN>
# Start Evilginx (authorized AiTM/MFA-bypass reverse proxy); phishlets proxy the real login so you capture the session cookie, not just the password.
evilginx2 -p ./phishlets
# Bind a phishlet to your domain/IP inside the Evilginx console.
config domain <DOMAIN>; config ipv4 <LHOST>; phishlets hostname <PHISHLET> login.<DOMAIN>; phishlets enable <PHISHLET>
# Generate the unique lure URL to place in the email body.
lures create <PHISHLET>; lures get-url <ID>
# Social-Engineer Toolkit's Website Attack > Credential Harvester clones a login page for a quick harvest portal (lab/demo use).
setoolkit
```

## Detection & OPSEC

Phishing leaves a broad trail across email and identity telemetry. Secure email gateways and Defender for Office 365 inspect sender reputation, SPF/DKIM/DMARC alignment, and URLs (detonation / Safe Links); newly-registered or look-alike domains and freshly-issued TLS certs (visible in Certificate Transparency logs) are actively hunted. Clicks and credential posts appear in proxy/DNS logs and the portal's own logs; reverse-proxy phishing (Evilginx) is caught by impossible-travel / unfamiliar-session sign-ins and anomalous-session or token-binding detections. The one-click 'Report Phish' button is often the fastest alarm. Lower the noise by warming the domain, aligning email auth, narrowing target lists, and using short-lived lures — but assume a trained SOC and register your infrastructure with the client beforehand.

## Remediation

Deploy phishing-resistant MFA (FIDO2/WebAuthn passkeys), which defeats both credential harvesting and reverse-proxy session theft, backed by conditional access (device compliance, token protection). Enforce inbound email authentication (SPF, DKIM, DMARC at p=reject), external-sender banners, URL detonation/rewriting, and attachment sandboxing at the gateway. Run continuous security-awareness training with an easy one-click reporting button wired to the SOC, and monitor CT logs and domain registrations for look-alike domains. Alert on anonymous and impossible-travel sign-ins and revoke sessions automatically on risk.

## References

- https://attack.mitre.org/techniques/T1566/
- https://docs.getgophish.com/
- https://github.com/kgretzky/evilginx2

