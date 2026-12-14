# 15. Remediation Guide (offensive phase)

The blue-team half of the offensive deliverable. For each weakness the attack chain exploited in
the lab, this guide gives the root cause, the fix (with code where the fix is code), how to
verify the fix, and how to detect an attempt. The per-step remediation and detection texts in
the offensive PDF come from the same knowledge (`backend/qnsentry/offensive/attack.py` and
`defender.py`); this guide adds the concrete changes to the lab code.

Order: fix the first two and the chain is broken at its first step; the rest is defence in
depth, so that one mistake no longer leads to the internal network.

| # | Weakness | Step(s) it enables | ATT&CK | Priority |
|---|---|---|---|---|
| 1 | SQL injection in login and search | Login bypass, data extraction | T1190 | Critical |
| 2 | Weak default admin password, no lockout | Password guessing | T1110 | Critical |
| 3 | OS command injection in the diagnostics tool | Shell on the portal | T1059 | Critical |
| 4 | NOPASSWD sudo on python3 | Root in the container | T1068 | High |
| 5 | SSRF in the admin health check | Internal discovery and loot | T1046, T1090 | High |
| 6 | Flat network, no egress limits | Reaching the internal host at all | T1046 | Medium |
| 7 | Missing logs (no login log, no syslog, silent internal host) | Steps go unseen | (detection) | Medium |

## 15.1 SQL injection (T1190)

**Root cause.** `vuln-app/app.py` builds its SQL by pasting input into a string:
`f"... WHERE username = '{username}' AND password = '{password}'"`. Input like `admin' -- `
changes the query itself.

**Fix.** Parameter binding, in every query:

```python
row = db().execute(
    "SELECT username, role FROM users WHERE username = ? AND password_hash = ?",
    (username, hash_password(password)),
).fetchone()

rows = db().execute(
    "SELECT name, title, office FROM employees WHERE name LIKE ?", (f"%{q}%",)
).fetchall()
```

Also: store password hashes (bcrypt or argon2), never plain text; show a generic error instead
of the SQL error (`SQL error: ...` helps an attacker); give the database account read access
only to what the page needs.

**Verify.** The login with `admin' -- ` fails, and the search for
`zzz' UNION SELECT value, name, '' FROM secrets -- ` returns no rows. Re-run the offensive run:
both T1190 steps must report "did not succeed".

**Detect.** Alert on SQL keywords in decoded query strings (UNION SELECT, `' OR`, `--`); log
logins in the application with the submitted username, because a POST body is not in the access
log.

## 15.2 Weak admin password (T1110)

**Root cause.** The admin account uses `admin123`, the 4th entry of a short guess list, and the
portal allows unlimited attempts. A wrong password returns HTTP 200, so failures are invisible in
the access log.

**Fix.** A long unique password (or better, SSO with MFA); a delay that grows after each failure
and a temporary lock after 5 failures per account; return 401 on a failed login so failures are
countable; ban known-weak passwords at creation.

**Verify.** The password-guessing step fails; a 6th wrong attempt within a minute is refused.

**Detect.** More than 3 `POST /login` from one address within 60 seconds, or 3 failures for one
account within 5 minutes from any address. A threshold of 10 a minute would have missed this run.

## 15.3 OS command injection (T1059)

**Root cause.** The diagnostics tool runs `subprocess.run(f"ping -c 1 -W 2 {host}", shell=True)`,
so `127.0.0.1; id` runs `id` too.

**Fix.** Never build a shell command from input: pass an argument list without a shell, and
validate the input first.

```python
import ipaddress, subprocess

try:
    address = str(ipaddress.ip_address(request.args.get("host", "")))
except ValueError:
    return "Invalid address", 400
result = subprocess.run(["ping", "-c", "1", "-W", "2", address], capture_output=True, text=True, timeout=5)
```

**Verify.** `127.0.0.1; id` returns 400; the command-injection step fails, and the privilege
escalation and root-loot steps then have no shell to run in.

**Detect.** Shell metacharacters in the `host` parameter; a shell spawned by the web server
running anything other than `ping` (auditd or Sysmon for Linux).

## 15.4 Sudo misconfiguration (T1068)

**Root cause.** `/etc/sudoers.d/appuser` grants `appuser ALL=(root) NOPASSWD: /usr/local/bin/python3`.
An interpreter under sudo is root with extra steps (GTFOBins).

**Fix.** Remove the rule and the `sudo` package from the image: a web application needs no root
at runtime. If a privileged task is ever needed, give it a dedicated, fixed script with no
arguments, never an interpreter. Run the container read-only with `no-new-privileges`:

```yaml
vuln-app:
  read_only: true
  security_opt: ["no-new-privileges:true"]
  cap_drop: [ALL]
```

**Verify.** `sudo -n true` as `appuser` fails; the escalation step reports that sudo did not
grant root.

**Detect.** Forward the container's auth log or enable auditd: by default the sudo line is lost
because the container has no syslog. Alert on sudo by a service account.

## 15.5 SSRF in the health check (T1046, T1090)

**Root cause.** `/admin/healthcheck?url=` fetches any URL from inside the lab, so the portal is a
proxy into the internal network.

**Fix.** Replace the free URL by a fixed list of named checks:

```python
CHECKS = {"database": "http://db:5432/health", "search": "http://search:9200/_cluster/health"}

name = request.args.get("check", "")
if name not in CHECKS:
    return "Unknown check", 400
url = CHECKS[name]
```

If a free URL is ever unavoidable: resolve the host, refuse private, loopback and link-local
ranges, and do not follow redirects.

**Verify.** A health check for `http://internal-host:8000/` is refused; both pivot steps fail.

**Detect.** A health check for a URL outside its list; bursts to many hosts or ports (the
discovery step tries 12 combinations).

## 15.6 Network segmentation and egress (T1046)

**Root cause.** The portal sits on both the edge and the internal network and may connect to
anything on it.

**Fix.** Only connect the portal to the internal services it needs, on the ports it needs
(network policies or firewall rules between containers); deny everything else by default, also
outbound from the edge.

**Verify.** From the portal container, `internal-host:8000` is unreachable.

## 15.7 Logging gaps (detection)

The defender view of the offensive report shows that, with default logging, several steps leave
a trace that looks like normal use or no trace at all. Close those gaps:

| Gap | Change |
|---|---|
| Login payloads and failures are not logged | Application log of every login attempt (username, result, source address), 401 on failure |
| The sudo line is lost (no syslog in the container) | Forward auth logs, or auditd on the host with container awareness |
| Reads of sensitive files leave no trace | auditd watch, e.g. `-w /root/flag.txt -p r` |
| `internal-host` keeps no request log (GDPR choice) | Log at the network layer (flow logs) instead of per request, centrally, with a retention period |
| Logs live on the compromised host | Ship them to a central collector the edge host cannot modify |

## 15.8 Re-test

After the fixes, run a new offensive run against the same lab target. The expected result is a
report where every step "did not succeed" and the defender view shows the attempts as logged.
That report, next to the first one, is the before/after proof of the remediation.
