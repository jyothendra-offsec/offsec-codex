---
id: COL-INFO-REPOSITORIES
title: "Data from Information Repositories (SharePoint, Confluence, Wikis)"
category: collection
attack: ["T1213", "T1213.001", "T1213.002"]
platforms: ["web", "cloud", "ad", "windows"]
tags: ["sharepoint", "confluence", "wiki", "m365", "data-mining"]
tools: ["pnp.powershell", "curl", "msgraph", "o365-attack-toolkit"]
risk: medium
---
# Data from Information Repositories (SharePoint, Confluence, Wikis)

> **ATT&CK:** T1213, T1213.001, T1213.002 · **Category:** Collection · **Platforms:** web, cloud, ad, windows · **OPSEC risk:** medium

## Overview

Internal collaboration platforms — Confluence, on-prem and SharePoint Online, OneDrive, OneNote and homegrown wikis — concentrate network diagrams, runbooks, onboarding guides, architecture docs and, very often, plaintext credentials and API keys. A single authenticated search for terms like "password" across a tenant or space surfaces secrets quickly, and because the access uses legitimate app credentials it generates far less noise than touching endpoints. Operators enumerate sites/spaces, run keyword searches, then download the specific documents that match.

## Commands

```bash
# Confluence CQL full-text search for secret keywords across all readable spaces.
curl -su '<USER>:<PASSWORD>' "https://<CONFLUENCE_HOST>/rest/api/content/search?cql=text~%22password%22&limit=50"
# Export the raw storage-format body of a located Confluence page, including inline credentials.
curl -su '<USER>:<PASSWORD>' "https://<CONFLUENCE_HOST>/rest/api/content/<PAGE_ID>?expand=body.storage"
# Enumerate every SharePoint Online site collection to map where sensitive content lives.
Connect-PnPOnline -Url https://<TENANT>-admin.sharepoint.com -Interactive; Get-PnPTenantSite | Select-Object Url,Owner,Template
# Tenant/site keyword search via the Microsoft Search API for documents likely to hold secrets.
Connect-PnPOnline -Url https://<TENANT>.sharepoint.com/sites/<SITE> -Interactive; Submit-PnPSearchQuery -Query 'password filetype:docx OR filetype:xlsx' -All
# Query the SharePoint Search REST endpoint directly with a bearer token, no GUI required.
curl -H "Authorization: Bearer <TOKEN>" "https://<TENANT>.sharepoint.com/_api/search/query?querytext='password'&rowlimit=50"
# Download a specific document-library file once a search hit is confirmed.
Get-PnPFile -Url "/sites/<SITE>/Shared Documents/<FILE>" -Path <OUTDIR> -AsFile
# Microsoft Graph unified search spanning SharePoint and OneDrive content in one call.
curl -H "Authorization: Bearer <TOKEN>" -H "Content-Type: application/json" -X POST https://graph.microsoft.com/v1.0/search/query -d '{"requests":[{"entityTypes":["driveItem"],"query":{"queryString":"password"}}]}'
```

## Detection & OPSEC

These actions are quieter than endpoint collection but fully auditable server-side. In M365 the Unified Audit Log (Purview) records SearchQueryPerformed, FileAccessed/FileAccessedExtended, FilePreviewed and FileDownloaded, plus SharePoint admin operations; Entra ID sign-in logs capture the OAuth app (PnP uses the well-known 'PnP Management Shell' client ID) and source location. Microsoft Defender for Cloud Apps and Defender for Office raise mass-download and unusual-activity alerts, so bulk downloads or a tenant-wide search for "password" from one principal are high-signal. On Atlassian, Confluence access and audit logs record content views, searches and REST API calls, and a single account hammering /rest/api/content/search with secret-keyword CQL stands out; legacy basic auth against the REST API is itself an indicator. Using a legitimate OAuth app is quieter than registering a custom one, but the app ID, volume and timing are all logged.

## Remediation

Enable and actively monitor the Unified Audit Log and Atlassian audit log; alert on bulk search/download and on secret-keyword searches from a single account. Enforce least privilege: review SharePoint site/library and Confluence space permissions, remove org-wide/'Everyone except external'/anonymous-link access, and curb guest sharing. Run secret scanning across wikis and repositories, remove embedded credentials and rotate anything exposed. Apply Microsoft Purview DLP and sensitivity labels to SharePoint/OneDrive and enable Defender for Cloud Apps mass-download and anomaly policies. Require Conditional Access (MFA, device/location) and block legacy authentication; restrict which OAuth apps may access the tenant. For Confluence, enforce SSO/MFA, disable basic auth on the REST API, and review space permissions regularly.

## References

- https://attack.mitre.org/techniques/T1213/002/
- https://attack.mitre.org/techniques/T1213/001/
- https://pnp.github.io/powershell/cmdlets/Submit-PnPSearchQuery.html

