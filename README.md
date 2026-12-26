# ShadowStack — Offensive Security Range

A **deliberately vulnerable, multi-service lab** and a fully automated **attack
chain** that goes from an anonymous outsider to **remote code execution on an
internal, non-internet-facing service** — through a realistic chain of web
vulnerabilities, not a single bug.

> ⚠️ **Lab use only.** Every service here is insecure on purpose. Run it on your
> own machine (localhost / an isolated Docker network) and only ever point the
> exploit scripts at this range or systems you are explicitly authorised to
> test. Nothing here is meant to be deployed or exposed to a network.

ShadowStack models a small SaaS called **InvoiceHub**: a public API behind an
nginx edge, plus an **internal "metadata"/admin service** that is never exposed
to the host — the kind of internal endpoint teams assume is safe *because* it is
unreachable from outside. The whole point of the range is to show how one
Server-Side Request Forgery turns that assumption into full compromise.

---

## Architecture

```
                 host :8080
                     │
        ┌────────────▼────────────┐
        │   edge  (nginx)         │   only published entrypoint
        └────────────┬────────────┘
                     │ proxies /
        ┌────────────▼────────────┐        ┌───────────────────────────┐
        │   app  (Flask)          │  SSRF  │  metadata (Flask)         │
        │   InvoiceHub public API ├───────►│  internal-only:           │
        │   • SQLi login          │        │  • cloud IAM credentials  │
        │   • forgeable JWT       │        │  • internal admin token   │
        │   • IDOR invoices       │        │  • db-config (token-gated)│
        │   • SSRF avatar fetch   │        │  • diag ping → cmd inject │
        └─────────────────────────┘        └───────────────────────────┘
          internal network only              NO host port — reachable
          (reached via the edge)             ONLY from inside the network
```

The `metadata` service has **no published port**. From the host you cannot touch
it. The attacker reaches it anyway by abusing the SSRF in `app`.

---

## Quick start

```bash
docker compose up -d --build        # bring up edge + app + metadata
cd exploits
pip install -r requirements.txt     # pyjwt, requests
TARGET=http://127.0.0.1:8080 METADATA_INTERNAL=http://metadata:8000 python chain.py
docker compose down                 # tear the range down
```

`chain.py` runs the whole attack end to end and prints PASS/FAIL per stage, so it
also serves as an integration check that every intended vulnerability still
works. Each stage is a standalone script too (`python stage04_ssrf.py`).

---

## The attack chain

| # | Stage | Vulnerability | OWASP | Approx. CVSS v3.1 |
|---|-------|---------------|-------|-------------------|
| 1 | Recon | Information / version disclosure | API8 / A05 | — |
| 2 | Auth bypass + privesc | SQL injection **and** hard-coded, forgeable JWT secret | A03 / A07 | 9.8 / 9.1 Critical |
| 3 | IDOR | Broken Object Level Authorization | API1 / A01 | 6.5 Medium |
| 4 | SSRF → internal creds | Server-Side Request Forgery | A10 | 9.1 Critical |
| 5 | SSRF → RCE | OS command injection on the internal service | A03 | 9.9 Critical |
| 6 | Post-exploitation | Secret/credential exfiltration via RCE | — | — |

**Chain impact:** an unauthenticated attacker reaches internal cloud credentials,
database credentials, and root-level command execution on a host that was never
exposed to the internet — a textbook SSRF pivot.

Full technical write-ups (request/response, impact, remediation, CVSS vector) are
in [`writeups/`](writeups/). Start with [`writeups/00-overview.md`](writeups/00-overview.md).

---

## What each service gets wrong (and the fix)

| Service | Vulnerability | Secure approach |
|---------|---------------|-----------------|
| `app` `/api/login` | SQL injection (string-built query) | parameterised queries |
| `app` JWT | hard-coded low-entropy secret in source | random 256-bit secret from a secrets manager |
| `app` `/api/invoices/<id>` | IDOR — no ownership/tenant check | enforce object-level authorization |
| `app` `/api/avatar/preview` | SSRF — fetches any URL | host/scheme allow-list, block private ranges, no redirects |
| `metadata` | internal secrets reachable with no network control | network policy + don't rely on "internal = safe" |
| `metadata` `/internal/diag/ping` | OS command injection | never pass input to a shell; use a library, validate input |

The consolidated defensive view is in
[`writeups/REMEDIATION.md`](writeups/REMEDIATION.md).

---

## Capturing your own evidence

The write-ups describe the requests and responses but **ship no screenshots** —
bring up the range yourself and capture the terminal / Burp evidence from your
own run. That keeps the artefacts genuinely yours.

## Scope & ethics

Built for learning, portfolio demonstration, and practising the discover →
exploit → chain → report → remediate workflow. Use it only against this lab or
systems you own or are explicitly authorised to test.

## Author

**Mohd Arman Chaudhary** — [github.com/armnsec](https://github.com/armnsec)
