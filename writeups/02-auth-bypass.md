# 02 — Authentication bypass & privilege escalation

Two independent issues give initial access and then admin.

## 2a. SQL injection — authentication bypass

**Endpoint:** `POST /api/login`
**OWASP:** A03 Injection
**Severity:** Critical — **CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H (9.8)**

### Cause
Credentials are concatenated straight into the SQL query
(`services/app/app.py`, `login()`):
```python
query = f"SELECT username, role, tenant FROM users WHERE username='{u}' AND password='{p}'"
```

### Proof of concept
```
POST /api/login
{"username": "' OR '1'='1' -- ", "password": "x"}
→ 200 OK  {"token": "<JWT for the first user, alice>"}
```
The injected `OR '1'='1'` makes the WHERE clause always true and `--` comments
out the password check, returning a valid session with no credentials.

## 2b. Forgeable JWT — privilege escalation

**OWASP:** A07 Identification & Authentication Failures
**Severity:** Critical — **CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N (9.1)**

### Cause
The HS256 signing secret is hard-coded in `services/app/app.py`
(`JWT_SECRET = "invoicehub-dev-secret"`). Anyone who reads the source — or
brute-forces the weak secret — can mint tokens with any claims.

### Proof of concept
Forge a token with `role=admin` signed with the known secret, then:
```
GET /api/admin/users      Authorization: Bearer <forged admin token>
→ 200 OK  [ {alice,user,acme}, {bob,user,globex}, {admin,admin,invoicehub} ]
```

## Impact
Full authentication bypass plus arbitrary role assignment: the attacker is now
an admin with a valid token, with no real credentials anywhere in the flow.

Run it: `python stage02_auth.py`
