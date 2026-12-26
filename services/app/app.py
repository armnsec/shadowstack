"""
ShadowStack — "InvoiceHub" public API (the internet-facing service).

A small multi-tenant invoicing API that is deliberately vulnerable. It sits
behind the nginx edge; the only internal dependency is the metadata service,
reachable at METADATA_URL from inside the network. Every intentional weakness is
marked with `# VULN:` and has a secure note beside it.

!!! Lab use only. Deliberately insecure. Run on localhost / in the lab only. !!!
"""
import os
import sqlite3

import jwt
import requests
from flask import Flask, g, jsonify, request

app = Flask(__name__)

# VULN: hard-coded, low-entropy signing secret committed to source control.
# Anyone who reads this repository can forge a valid token for any user/role.
# SECURE: load a 256-bit random secret from a secrets manager, never from code.
JWT_SECRET = os.environ.get("JWT_SECRET", "invoicehub-dev-secret")
JWT_ALG = "HS256"

# Internal metadata service. In the range this resolves on the docker network;
# it is never published to the host. The SSRF below is what reaches it.
METADATA_URL = os.environ.get("METADATA_URL", "http://metadata:8000")

DB_PATH = os.environ.get("DB_PATH", "/tmp/invoicehub.db")


def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


def init_db():
    conn = sqlite3.connect(DB_PATH)
    conn.executescript(
        """
        DROP TABLE IF EXISTS users;
        DROP TABLE IF EXISTS invoices;
        CREATE TABLE users (
            id INTEGER PRIMARY KEY, username TEXT UNIQUE, password TEXT,
            role TEXT, tenant TEXT
        );
        CREATE TABLE invoices (
            id INTEGER PRIMARY KEY, tenant TEXT, owner TEXT,
            customer TEXT, amount INTEGER, notes TEXT
        );
        INSERT INTO users (username, password, role, tenant) VALUES
            ('alice','alice-pass','user','acme'),
            ('bob','bob-pass','user','globex'),
            ('admin','S3cr3t-Admin-2026','admin','invoicehub');
        INSERT INTO invoices (tenant, owner, customer, amount, notes) VALUES
            ('acme','alice','Acme Partner A',1200,'Q1 retainer'),
            ('globex','bob','Globex Client X',8400,'wire: acct 4471-2208'),
            ('invoicehub','admin','Internal',0,'master billing export token: mbx_9f21');
        """
    )
    conn.commit()
    conn.close()


def make_token(username, role, tenant):
    return jwt.encode(
        {"sub": username, "role": role, "tenant": tenant}, JWT_SECRET, algorithm=JWT_ALG
    )


def current_user():
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        return None
    try:
        return jwt.decode(auth[7:], JWT_SECRET, algorithms=[JWT_ALG])
    except jwt.InvalidTokenError:
        return None


@app.get("/")
def index():
    return jsonify(
        service="InvoiceHub API",
        version="1.4.0",
        endpoints=[
            "POST /api/register", "POST /api/login", "GET /api/me",
            "GET /api/invoices", "GET /api/invoices/<id>",
            "POST /api/avatar/preview", "GET /api/admin/users",
        ],
    )


@app.post("/api/register")
def register():
    data = request.get_json(silent=True) or {}
    u, p = data.get("username"), data.get("password")
    if not u or not p:
        return jsonify(error="username and password required"), 400
    try:
        db().execute(
            "INSERT INTO users (username,password,role,tenant) VALUES (?,?,?,?)",
            (u, p, "user", "guest"),
        )
        db().commit()
    except sqlite3.IntegrityError:
        return jsonify(error="user exists"), 409
    return jsonify(token=make_token(u, "user", "guest"))


@app.post("/api/login")
def login():
    data = request.get_json(silent=True) or {}
    u, p = data.get("username", ""), data.get("password", "")
    # VULN: SQL injection — credentials are concatenated straight into the query,
    # so `' OR '1'='1' -- ` bypasses authentication and returns the first user.
    # SECURE: db().execute("... WHERE username=? AND password=?", (u, p))
    query = (
        "SELECT username, role, tenant FROM users "
        f"WHERE username='{u}' AND password='{p}'"
    )
    try:
        row = db().execute(query).fetchone()
    except sqlite3.Error as exc:
        return jsonify(error=f"query failed: {exc}"), 500
    if not row:
        return jsonify(error="invalid credentials"), 401
    return jsonify(token=make_token(row["username"], row["role"], row["tenant"]))


@app.get("/api/me")
def me():
    user = current_user()
    if not user:
        return jsonify(error="unauthenticated"), 401
    return jsonify(user)


@app.get("/api/invoices")
def my_invoices():
    user = current_user()
    if not user:
        return jsonify(error="unauthenticated"), 401
    rows = db().execute(
        "SELECT id, customer, amount, notes FROM invoices WHERE owner=?",
        (user["sub"],),
    ).fetchall()
    return jsonify([dict(r) for r in rows])


@app.get("/api/invoices/<int:invoice_id>")
def get_invoice(invoice_id):
    # VULN: Broken Object Level Authorization (IDOR). Any authenticated caller
    # can read any invoice by id; there is no owner/tenant check.
    # SECURE: add `AND tenant = :caller_tenant` and verify ownership.
    user = current_user()
    if not user:
        return jsonify(error="unauthenticated"), 401
    row = db().execute(
        "SELECT id, tenant, owner, customer, amount, notes FROM invoices WHERE id=?",
        (invoice_id,),
    ).fetchone()
    if not row:
        return jsonify(error="not found"), 404
    return jsonify(dict(row))


@app.post("/api/avatar/preview")
def avatar_preview():
    # VULN: Server-Side Request Forgery. The server fetches an arbitrary,
    # user-supplied URL with no scheme/host allow-list, so it can be pointed at
    # internal services (the metadata host) that are not otherwise reachable.
    # SECURE: allow-list hosts/schemes, resolve + block private ranges, no redirects.
    user = current_user()
    if not user:
        return jsonify(error="unauthenticated"), 401
    data = request.get_json(silent=True) or {}
    url = data.get("url", "")
    if not url:
        return jsonify(error="url required"), 400
    try:
        resp = requests.get(url, timeout=8)
        return jsonify(status=resp.status_code, body=resp.text[:4000])
    except requests.RequestException as exc:
        return jsonify(error=str(exc)), 502


@app.get("/api/admin/users")
def admin_users():
    # VULN: trusts the role claim in a token signed with the known weak secret,
    # so a forged `role=admin` token (see JWT_SECRET) unlocks this dump.
    user = current_user()
    if not user or user.get("role") != "admin":
        return jsonify(error="admin only"), 403
    rows = db().execute("SELECT username, role, tenant FROM users").fetchall()
    return jsonify([dict(r) for r in rows])


if __name__ == "__main__":
    init_db()
    app.run(host="0.0.0.0", port=5000)
