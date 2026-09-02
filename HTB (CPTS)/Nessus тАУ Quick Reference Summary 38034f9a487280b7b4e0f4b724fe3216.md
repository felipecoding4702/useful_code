# Nessus – Quick Reference Summary

## Scan Setup

- Create scans via **New Scan** → choose a template (Discovery, Vulnerabilities, Compliance)
- Common templates: Host Discovery, Basic Network Scan, Advanced Scan, Web Application Tests
- Key settings: port range, service discovery, safe checks, ping options, max concurrent checks

## Scan Policies

- Save customized scan configs as reusable **policies** (appear under *User Defined* templates)
- Policies can be exported/imported between Nessus instances

## Plugins

- Written in NASL; rated Critical / High / Medium / Low / Info
- **Plugin Rules** let you suppress false positives for specific hosts/plugin IDs

## Credentials

- Supports SSH, Windows (password, NTLM, Kerberos, LM hash), databases (MySQL, MSSQL, Oracle, etc.), and web/HTTP auth
- Credentialed scans yield deeper results

## Reports & Exports

| Format | Use |
| --- | --- |
| `.pdf` / `.html` | Executive Summary or custom report – easy to share |
| `.csv` | Select columns; good for Splunk or stakeholder handoff |
| `.nessus` (XML) | Scan settings + plugin output; import into other tools |
| `.db` | Full scan data including KB, Audit Trail, attachments |

> ⚠️ Scan reports are **supplementary data only** – never the final client deliverable.
> 

## CLI Download

Use `nessus-report-downloader` (Ruby script) to pull all formats via the Nessus REST API.

# OpenVAS (Greenbone Security Assistant)

## Overview

Web-based vulnerability scanner. Access via browser → **Scans** tab to run/view scans, **Configurations** tab to set up targets.

---

## Scan Configurations

| Config | Purpose | Finds Vulns? |
| --- | --- | --- |
| Base | Host status + OS info | ❌ |
| Discovery | Services, ports, hardware, software | ❌ |
| Host Discovery | Just checks if host is alive (ping) | ❌ |
| System Discovery | Like Discovery but deeper, OS + hardware | ❌ |
| **Full and Fast** | **Recommended** — best NVT checks based on open ports | ✅ |

---

## Setup Workflow

```
1. Configurations → Targets → Add target (IP, port list, alive test)
2. Scans → New Task (wizard icon)
3. Select target + scan config
4. Run → takes 30-60 min
```

**Authenticated vs Unauthenticated:**

- **Authed** — provide credentials (root/Administrator) → more vulnerabilities found
- **Unauthed** — no creds → limited results, only what's externally visible

---

## Scan Types in Practice

```
Unauthenticated → what an external attacker sees
Authenticated   → what an insider/compromised account sees (much more detail)
```