# ShadowStack — Assessment Overview

**Target:** InvoiceHub range (edge + app + internal metadata service)
**Assessment type:** Grey-box web application / API penetration test of a lab
**Standards:** OWASP Top 10 (2021), OWASP API Security Top 10 (2023), CVSS v3.1
**Tester:** Mohd Arman Chaudhary

## Executive summary

A single externally reachable service (the InvoiceHub API) exposes a chain of
web vulnerabilities that lets an **unauthenticated attacker** reach **remote code
execution as root on an internal service that is not published to the network**.

The decisive issue is a Server-Side Request Forgery (SSRF): the public app
fetches arbitrary, attacker-supplied URLs server-side, so it can be used as a
proxy into the internal network. From there the attacker reads internal cloud
and database credentials and then exploits an OS command injection on the
internal diagnostics endpoint — a boundary that network isolation alone was
expected to protect.

## Findings

| # | Finding | Severity | CVSS v3.1 |
|---|---------|----------|-----------|
| 1 | SQL injection — authentication bypass | Critical | 9.8 |
| 2 | Hard-coded, forgeable JWT signing secret | Critical | 9.1 |
| 3 | Broken Object Level Authorization (IDOR) | Medium | 6.5 |
| 4 | SSRF to internal metadata / credential theft | Critical | 9.1 |
| 5 | OS command injection → RCE (internal) | Critical | 9.9 |

## Attack chain

1. **Recon** — fingerprint the edge, enumerate API endpoints, spot the SSRF and
   login sinks. → [01-recon.md](01-recon.md)
2. **Auth bypass + privesc** — SQLi logs in with no credentials; the JWT secret
   is in source, so an admin token is forged. → [02-auth-bypass.md](02-auth-bypass.md)
3. **IDOR** — one user token reads every tenant's invoices. → [03-idor.md](03-idor.md)
4. **SSRF** — the app fetches the internal metadata host and leaks cloud
   credentials, the internal admin token, and DB creds. → [04-ssrf.md](04-ssrf.md)
5. **RCE** — SSRF reaches the internal command-injection sink → root execution.
   → [05-rce.md](05-rce.md)
6. **Post-exploitation** — exfiltrate secrets from the internal host.
   → [06-postexploitation.md](06-postexploitation.md)

Consolidated fixes: [REMEDIATION.md](REMEDIATION.md).

## Scope & limitations

Lab exercise against an application built to be intentionally vulnerable, to
practise discovery, exploitation, chaining, and reporting. CVSS scores are the
tester's own estimates for a realistic deployment of each weakness.
