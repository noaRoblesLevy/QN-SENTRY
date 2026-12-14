"""INTENTIONALLY VULNERABLE lab target for QN-Sentry's offensive phase (#99, docs 12.3).

This is NOT production code and must never run outside the isolated BadSecurityInc student
lab. The SQL injection and the weak credentials below are planted on purpose, so the
offensive phase (#104 initial access) has a real weakness to exploit. Everything is
fictitious: the people, the "secret" and the credentials. No real personal data (GDPR, 5.3).

Planted weaknesses:
- SQL injection: both the login and the employee search build SQL by string concatenation,
  so input like  ' OR '1'='1' --  bypasses the login, and a UNION in the search leaks other
  tables (the admin password hash and the planted flag).
- Weak credentials: the admin password is a guessable value (admin / admin123), for the
  credential-attack step (#104).
- Server-side request forgery: the admin-only "service health check" fetches any URL the
  admin types, from inside the lab. The dev portal sits on the internal network, so this is
  the pivot into it (#105): an attacker who is admin can scan and read internal-host.
- OS command injection: the admin-only "network diagnostics" tool pastes its `host` argument
  straight into a shell "ping" command, so an admin can run arbitrary commands on the
  container (T1059). Chained with the container's planted sudo misconfiguration (see
  Dockerfile) and the root-only flag it exposes, this is the privilege-escalation and loot
  step of the post-exploitation phase (#105).

Safety: bind to 127.0.0.1 locally; on the VM it is reachable only from our own source IP
(firewalled), never the open internet like the public decoys. See README.md.
"""

import os
import sqlite3
import subprocess
import urllib.error
import urllib.request

from flask import Flask, g, render_template_string, request, session

DB_PATH = os.environ.get("VULN_DB_PATH", "/tmp/vuln-app.db")

# A planted flag that proves data exfiltration through the SQL injection.
FLAG = "QN-SENTRY{sql_injection_on_the_dev_portal}"

SEED = """
CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, password TEXT, role TEXT);
CREATE TABLE employees (id INTEGER PRIMARY KEY, name TEXT, title TEXT, office TEXT);
CREATE TABLE secrets (id INTEGER PRIMARY KEY, name TEXT, value TEXT);
INSERT INTO users (username, password, role) VALUES
  ('admin', 'admin123', 'admin'),
  ('jdoe', 'Summer2026!', 'user');
INSERT INTO employees (name, title, office) VALUES
  ('John Doe', 'IT Manager', 'Antwerp'),
  ('Jane Roe', 'Accountant', 'Antwerp'),
  ('Sam Poe', 'Developer', 'Ghent');
INSERT INTO secrets (name, value) VALUES ('flag', :flag);
"""

app = Flask(__name__)
# A fresh key per start: sessions only need to last one lab run
app.secret_key = os.urandom(32)

# How much of a fetched page the health check shows
HEALTHCHECK_PREVIEW = 2000

PAGE = """
<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="robots" content="noindex, nofollow">
<title>BadSecurityInc dev portal</title>
<style>body{font-family:Arial,sans-serif;max-width:640px;margin:40px auto}
.notice{color:#999;font-size:12px;margin-top:32px}input{padding:6px;margin:4px 0}
table{border-collapse:collapse;margin-top:12px}td,th{border:1px solid #ccc;padding:4px 8px}</style>
</head><body>
<h1>BadSecurityInc dev portal</h1>
{% if message %}<p><b>{{ message }}</b></p>{% endif %}
<form method="post" action="/login">
  <div><input name="username" placeholder="username" autocomplete="off"></div>
  <div><input name="password" type="password" placeholder="password"></div>
  <button type="submit">Log in</button>
</form>
<form method="get" action="/search">
  <input name="q" placeholder="search employees" value="{{ q }}">
  <button type="submit">Search</button>
</form>
{% if rows is not none %}
<table><tr>{% for c in columns %}<th>{{ c }}</th>{% endfor %}</tr>
{% for row in rows %}<tr>{% for cell in row %}<td>{{ cell }}</td>{% endfor %}</tr>{% endfor %}</table>
{% endif %}
<p class="notice">BadSecurityInc is a fictitious company in a student project at Karel de Grote
University of Applied Sciences. This is an intentionally vulnerable lab target. Nothing here
is real and no real personal data is stored.</p>
</body></html>
"""


def db() -> sqlite3.Connection:
    if "db" not in g:
        fresh = not os.path.exists(DB_PATH) or os.path.getsize(DB_PATH) == 0
        g.db = sqlite3.connect(DB_PATH)
        if fresh:
            g.db.executescript(SEED.replace(":flag", f"'{FLAG}'"))
            g.db.commit()
    return g.db


@app.teardown_appcontext
def close_db(_exc: object) -> None:
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


@app.get("/")
def index() -> str:
    return render_template_string(PAGE, message=None, rows=None, columns=[], q="")


@app.post("/login")
def login() -> str:
    username = request.form.get("username", "")
    password = request.form.get("password", "")
    # VULNERABLE ON PURPOSE: string-built SQL, so ' OR '1'='1' -- bypasses the check.
    # The fix in production is parameter binding: "... WHERE username = ? AND password = ?".
    query = f"SELECT username, role FROM users WHERE username = '{username}' AND password = '{password}'"  # noqa: S608
    try:
        row = db().execute(query).fetchone()
    except sqlite3.Error as error:
        return render_template_string(PAGE, message=f"SQL error: {error}", rows=None, columns=[], q="")
    if row:
        session["user"], session["role"] = row[0], row[1]
        return render_template_string(PAGE, message=f"Welcome {row[0]} ({row[1]})", rows=None, columns=[], q="")
    return render_template_string(PAGE, message="Invalid username or password", rows=None, columns=[], q="")


@app.get("/admin/healthcheck")
def healthcheck() -> tuple[str, int] | str:
    if session.get("role") != "admin":
        return "Admins only", 403
    url = request.args.get("url", "")
    # VULNERABLE ON PURPOSE: any URL, any host, fetched from inside the lab (SSRF). The fix in
    # production is a fixed allowlist of the services to check, never a free URL.
    try:
        with urllib.request.urlopen(url, timeout=3) as response:  # noqa: S310
            body = response.read(HEALTHCHECK_PREVIEW).decode("utf-8", "replace")
            return f"UP {response.status}\n{body}"
    except urllib.error.HTTPError as error:
        # The service answered, just not with 2xx: it is still alive
        return f"UP {error.code}\n"
    except (urllib.error.URLError, OSError, ValueError) as error:
        reason = getattr(error, "reason", error)
        return f"DOWN {reason}\n"


@app.get("/admin/diagnostics")
def diagnostics() -> tuple[str, int] | str:
    if session.get("role") != "admin":
        return "Admins only", 403
    host = request.args.get("host", "")
    # VULNERABLE ON PURPOSE: a legacy "ping this host" tool that pastes the input straight
    # into a shell command, so "127.0.0.1; <anything>" runs <anything> too. The fix in
    # production is to never build a shell command from user input: a fixed argv with no
    # shell=True, or a strict allowlist regex on the input.
    command = f"ping -c 1 -W 2 {host}"
    try:
        result = subprocess.run(  # noqa: S602 (intentional, see docstring)
            command, shell=True, capture_output=True, text=True, timeout=5,
        )
        return result.stdout + result.stderr
    except subprocess.TimeoutExpired:
        return "Request timed out"


@app.get("/search")
def search() -> str:
    q = request.args.get("q", "")
    # VULNERABLE ON PURPOSE: string-built SQL again, so a UNION SELECT leaks other tables.
    query = f"SELECT name, title, office FROM employees WHERE name LIKE '%{q}%'"  # noqa: S608
    try:
        cursor = db().execute(query)
        rows = cursor.fetchall()
        columns = [d[0] for d in cursor.description]
    except sqlite3.Error as error:
        return render_template_string(PAGE, message=f"SQL error: {error}", rows=None, columns=[], q=q)
    return render_template_string(PAGE, message=None, rows=rows, columns=columns, q=q)


if __name__ == "__main__":
    # 0.0.0.0 inside the container; the host only exposes it on 127.0.0.1 (local) or behind
    # the lab firewall (VM). See docker-compose.vuln.yml and README.md.
    app.run(host="0.0.0.0", port=8000)
