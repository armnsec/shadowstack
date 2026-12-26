"""
ShadowStack — internal "metadata" / admin service.

This service simulates the kind of internal-only endpoint that normally sits
behind the network boundary (think of a cloud instance-metadata service plus a
little internal admin API). In the range it is deliberately NOT published to the
host: the only way to reach it from outside is by abusing the SSRF in the public
app. It is intentionally insecure for a lab — see each `# VULN:` marker.

!!! Lab use only. Do not deploy. !!!
"""
import os
import subprocess

from flask import Flask, Response, jsonify, request

app = Flask(__name__)

# VULN: long-lived internal admin token sitting on an internal service. Anyone
# who can reach this service (e.g. via SSRF) can read it and replay it.
INTERNAL_ADMIN_TOKEN = os.environ.get("INTERNAL_ADMIN_TOKEN", "int_adm_7f3a9c2e8b14d6")

# The "loot" an attacker is after once they can talk to the internal network.
CLOUD_CREDENTIALS = {
    "Code": "Success",
    "Type": "AWS-HMAC",
    "AccessKeyId": "AKIAINVOICEHUBLAB01",
    "SecretAccessKey": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYLAB-DO-NOT-USE",
    "Token": "FwoGZXIvYXdzLlab.fake.session.token",
    "internal_admin_token": INTERNAL_ADMIN_TOKEN,
    "Expiration": "2099-01-01T00:00:00Z",
}

DB_CONFIG = {
    "host": "db.invoicehub.internal",
    "port": 5432,
    "username": "invoicehub_app",
    "password": "Summer2026!invoicehub",
    "database": "invoicehub",
}


@app.get("/")
def index():
    return jsonify(
        service="invoicehub-internal-metadata",
        note="INTERNAL ONLY — not meant to be reachable from the public internet",
        endpoints=[
            "/latest/meta-data/iam/security-credentials/invoicehub-role",
            "/internal/db-config?token=<internal_admin_token>",
            "/internal/diag/ping?host=<host>",
        ],
    )


@app.get("/latest/meta-data/")
def meta_index():
    return Response("iam/\nhostname\nlocal-ipv4\n", mimetype="text/plain")


@app.get("/latest/meta-data/iam/security-credentials/")
def iam_role_name():
    return Response("invoicehub-role", mimetype="text/plain")


@app.get("/latest/meta-data/iam/security-credentials/invoicehub-role")
def iam_credentials():
    # VULN: credentials served to anyone who can issue a GET to this host.
    return jsonify(CLOUD_CREDENTIALS)


@app.get("/internal/db-config")
def db_config():
    # VULN: authorization by a bearer secret passed in the query string, so it
    # travels fine over a header-less SSRF and leaks into logs.
    token = request.args.get("token", "")
    if token != INTERNAL_ADMIN_TOKEN:
        return jsonify(error="forbidden"), 403
    return jsonify(DB_CONFIG)


@app.get("/internal/diag/ping")
def diag_ping():
    # VULN: OS command injection. The host parameter is concatenated into a
    # shell command, so `127.0.0.1; id` runs `id` on this container.
    host = request.args.get("host", "127.0.0.1")
    try:
        out = subprocess.run(
            f"ping -c 1 -W 1 {host}",
            shell=True,
            capture_output=True,
            text=True,
            timeout=8,
        )
        body = out.stdout + out.stderr
    except Exception as exc:  # pragma: no cover - lab diagnostics
        body = f"error: {exc}"
    return Response(body, mimetype="text/plain")


if __name__ == "__main__":
    # Drop a secret on disk so the RCE write-up has something to exfiltrate.
    try:
        with open("/opt/flag.txt", "w") as fh:
            fh.write("SHADOWSTACK{ssrf_chained_to_internal_rce}\n")
    except OSError:
        pass
    app.run(host="0.0.0.0", port=8000)
