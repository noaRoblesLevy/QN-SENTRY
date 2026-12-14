# Vulnerable lab services (offensive phase)

Part of issue #99 (docs 12.3). These are the **intentionally vulnerable** targets the
offensive phase attacks. Unlike the public decoys (`../staging`, `../decoy-ssh`), which only
*look* outdated, these are **genuinely exploitable**, so they are handled with more care.

Everything here is fictitious: the people, the credentials and the "secret"/flag. No real
personal data is stored (GDPR, legal framework 5.3), and request addresses are never logged.

## The services

| Service | Role | Planted weakness |
|---|---|---|
| `vuln-app` (dev portal) | Initial access (#104), privesc and loot (#105) | SQL injection in the login and the employee search (string-built SQL), a weak admin password `admin` / `admin123`, an admin-only "diagnostics" tool with an OS command injection, and (inside the container) a NOPASSWD sudo rule on python3 guarding a root-only flag |
| `internal-host` | Pivot / lateral movement (#105) | Not vulnerable itself; it is only reachable from the internal network, so you reach it by pivoting through `vuln-app`. Holds a planted flag |

## Run it locally

```bash
cd testenv/vm
docker compose -f docker-compose.vuln.yml up -d --build
```

- Dev portal: http://127.0.0.1:8082
- `internal-host` is **not** published; it is reachable only from inside the lab network.

Stop it with `docker compose -f docker-compose.vuln.yml down`.

## The planted attacks (what the offensive phase automates)

- **SQL injection, login bypass:** username `admin' -- ` with any password logs in, because
  the query is `... WHERE username = '<input>' AND password = '<input>'`.
- **SQL injection, data exfiltration:** search for
  `zzz' UNION SELECT value, name, '' FROM secrets -- ` to pull the flag out of another table.
- **Weak credentials:** `admin` / `admin123` is guessable for a credential-attack step.
- **OS command injection:** as an admin, `GET /admin/diagnostics?host=127.0.0.1; <command>`
  runs `<command>` on the container, because the "ping this host" tool pastes its input
  straight into a shell command.
- **Privilege escalation:** the container's `appuser` has a NOPASSWD sudo rule on
  `/usr/local/bin/python3` (see the Dockerfile) — a real-world, GTFOBins-style
  misconfiguration — so `sudo /usr/local/bin/python3 -c '...'` through the injection above is
  a full root shell.
- **Root-only loot:** `/root/flag.txt`, readable only after the privilege escalation.
- **Pivot:** from a shell on `vuln-app`, reach `internal-host` (e.g. `curl http://internal-host:8000`)
  to read the planted loot and its flag. It is not reachable from the host directly.

The production fix for the injections is parameter binding (`?` placeholders) for SQL and
never building a shell command from user input for the diagnostics tool; a NOPASSWD sudo rule
should never be given on a general-purpose interpreter. The offensive report (#106) pairs each
step with that remediation.

## Safety on the VM

The decoys are safe to expose to the internet because they are fake. **These services are
not.** On the VM, publish `vuln-app` only behind a firewall that allows our own source IP,
never `0.0.0.0/0`. `internal-host` stays unpublished. This slice is meant to run locally or
on the lab VM reachable only from us; it is deliberately not added to the public provisioning
(`provision.sh`) yet.
