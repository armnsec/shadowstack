# 03 — Broken Object Level Authorization (IDOR)

**Endpoint:** `GET /api/invoices/<id>`
**OWASP:** API1:2023 / A01 Broken Access Control
**Severity:** Medium — **CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N (6.5)**

## Cause
The handler validates only that the caller holds *a* valid token, then returns
the invoice by id with no ownership or tenant check
(`services/app/app.py`, `get_invoice()`).

## Proof of concept
With a single normal-user token (e.g. `alice`, tenant `acme`), walk the ids:
```
GET /api/invoices/1 → acme / alice   "Q1 retainer"
GET /api/invoices/2 → globex / bob   "wire: acct 4471-2208"
GET /api/invoices/3 → invoicehub / admin "master billing export token: mbx_9f21"
```
One user reads invoices belonging to other tenants, including an internal
billing-export token leaked in the notes field.

## Impact
Cross-tenant data exposure: any authenticated user can enumerate and read every
other tenant's financial records and any secrets embedded in them.

## Remediation
Scope every object lookup to the caller: add `AND tenant = :caller_tenant`
(or an explicit ownership check) and return 404 for anything the caller does not
own. Never rely on ids being hard to guess.

Run it: `python stage03_idor.py`
