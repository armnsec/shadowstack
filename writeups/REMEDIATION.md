# Remediation summary

Fixes in priority order (break the chain as early as possible).

## 1. SQL injection — `POST /api/login` (Critical)
Use parameterised queries; never build SQL by string concatenation.
```python
db.execute("SELECT username, role, tenant FROM users WHERE username=? AND password=?", (u, p))
```
Also hash passwords (bcrypt/argon2) instead of comparing plaintext.

## 2. JWT signing secret (Critical)
Load a random 256-bit secret from a secrets manager / environment at deploy
time, never hard-code it in source. Rotate on exposure. Pin the algorithm and
reject `alg: none`.

## 3. SSRF — `POST /api/avatar/preview` (Critical, the pivot)
- Allow-list the schemes (`https` only) and the exact hosts the feature needs.
- Resolve the hostname and **block private, loopback and link-local ranges**
  (RFC 1918, 127.0.0.0/8, 169.254.0.0/16, etc.).
- Disable or re-validate on redirects; set tight timeouts.
- Do not return raw upstream response bodies to the caller.

## 4. OS command injection — `/internal/diag/ping` (Critical)
Never use `shell=True` with user input. Pass an argument list and validate the
host is a valid IP/hostname:
```python
subprocess.run(["ping", "-c", "1", host], shell=False, timeout=5)
```

## 5. IDOR — `GET /api/invoices/<id>` (Medium)
Enforce object-level authorization: scope every lookup to the caller's
tenant/ownership and return 404 for anything else.

## 6. Defense in depth
- **Don't trust the network boundary.** Internal services still need
  authentication and input validation — SSRF erases "unreachable from outside."
- Give workloads least-privilege cloud roles; prefer short-lived credentials and
  block the metadata endpoint at the host (e.g. hop-limit / IMDSv2-style).
- Keep secrets out of API responses and out of free-text fields (the invoice
  `notes` leak in stage 3).
- Egress-filter outbound traffic from the app tier so an SSRF cannot freely
  reach internal hosts.
