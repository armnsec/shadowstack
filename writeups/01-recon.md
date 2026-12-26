# 01 — Reconnaissance

## Objective
Map the externally reachable surface and identify candidate sinks before
touching anything destructive.

## Method
- Request the edge root and read the API's self-describing endpoint list.
- Note the `Server` header for version fingerprinting.

## Evidence
```
GET http://127.0.0.1:8080/
→ { "service": "InvoiceHub API", "version": "1.4.0",
    "endpoints": [ "POST /api/login", "POST /api/avatar/preview", ... ] }
Server: nginx/1.27.5
```

## Observations
- `POST /api/login` — a classic injection candidate (authentication).
- `POST /api/avatar/preview` — "fetch a URL" behaviour, a prime SSRF candidate.
- `server_tokens on` leaks the exact nginx version (minor, aids fingerprinting).
- Only the edge is reachable; no sign of the internal service from outside —
  which is exactly what the SSRF later defeats.

## Impact
Low on its own, but it scopes the whole engagement: the two sinks found here are
the entry point (login) and the pivot (avatar preview).

Run it: `python stage01_recon.py`
