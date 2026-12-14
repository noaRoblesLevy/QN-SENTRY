# 14. Rules of Engagement (offensive phase)

These rules govern every active, offensive action QN-Sentry performs in the Cybersecurity course
(design: [12-offensive-security.md](12-offensive-security.md)). They are the written authorization
the legal chapter (5.7) relies on. Where a rule is enforced in code, the enforcing component is
named: a rule that only lives on paper is marked *Organisational*.

## 14.1 Parties and authorization

| | |
|---|---|
| Owner of the target | The QN-Sentry team (Noa Robles Levy, Quinten Morreel), owner of the domain `badsecurityinc.be`, the Google Cloud project `qn-sentry-lab` and every container in `testenv/vm/` |
| Operators | The same two team members, acting as operators of the platform |
| Authorization | Self-authorization: the owner of the target and the operator are the same people. Each operator confirms it again per run ("I am authorized to attack this target") and per step (approval), and the audit log keeps who did |
| Supervisor | The lecturer of the Cybersecurity course, informed through the Statement of Work |
| Period | The course period of the offensive phase (December 2026 to the presentation). After it, the lab is torn down (14.7) |

## 14.2 Scope

**In scope**, and nothing else:

- The vulnerable lab services in `testenv/vm/docker-compose.vuln.yml`: the dev portal (`vuln-app`) and the internal pivot host (`internal-host`), locally on `127.0.0.1:8082` or on the lab VM `badsecurityinc-vm` behind a firewall that allows only the operator's own source address.
- The domain `badsecurityinc.be` and its subdomains, but only for a domain marked as a lab target (14.4).

**Out of scope**, always:

- Any system the team does not own, including the hosting providers of our own domains (Vercel, one.com, Google's infrastructure outside our VM), the lookalike domain `badsecuritylnc.be`, and the real domains used for passive false-positive checks (5.1).
- Denial of service, load testing, or anything aimed at availability.
- Social engineering of real people, phishing mail to real addresses.
- Persistence outside the lab containers, and any change to the VM's host operating system.

## 14.3 Permitted techniques

Only the steps in the planner's catalog (`backend/qnsentry/offensive/chain.py`). The planner, AI or rules, can only choose from this list; it never writes an exploit, a URL or a parameter.

| Phase | Step | ATT&CK |
|---|---|---|
| Initial access | SQL injection login bypass, SQL injection data extraction | T1190 |
| Credential access | Admin password guessing (6 passwords, one account) | T1110 |
| Execution | Command injection on the legacy diagnostics tool | T1059 |
| Privilege escalation | Sudo misconfiguration inside the `vuln-app` container | T1068 |
| Collection | Root-only loot in the `vuln-app` container | T1005 |
| Discovery | Internal service discovery through the portal (4 hosts x 3 ports) | T1046 |
| Command and control | Internal loot collection through the portal | T1090 |

A new technique needs a code change, a review and a merge into `main` before it can be run: there is no way to run an ad-hoc command against a target.

## 14.4 Safeguards enforced in code

| Rule | Enforced by |
|---|---|
| Only a domain explicitly marked as a lab target can be attacked | `lab_target` flag (migration 0006), checked by the authorization gate `authorize_offensive()` (#100) |
| The domain must be owned and verified: permission confirmed and the `qn-sentry-verify` TXT record present **at the moment of every step** | The gate re-runs a fresh TXT lookup before each step (#100, #101) |
| The attacked URL must belong to that domain (or be loopback for the local lab) | `lab_url_allowed()` in `offensive/scope.py` (#101) |
| A human starts every run and approves every single step before it is sent | Run status `awaiting_approval`, `POST /offensive/runs/{id}/approve` (#107); the worker refuses a step that is not the approved one |
| Every action is recorded, including refusals, and the record cannot be altered | Append-only `offensive_audit_log` with a trigger refusing UPDATE, DELETE and TRUNCATE (#107) |
| Every run can be stopped at once | Per-run stop and a global kill switch, checked before every step (#101, #102) |
| The exploitable services are never on the open internet | `vuln-app` bound to `127.0.0.1` in compose; on the VM only behind a source-IP firewall; `internal-host` never published (#99) |
| The AI planner cannot widen the scope | It chooses from the catalog only; anything else falls back to the rule planner (#103, #108) |

## 14.5 Data

The lab holds only fictitious data (5.4): made-up employees, fake secrets and flags of the form `QN-SENTRY{...}`. Loot is stored in the run's step results and the report, and is deleted with the domain. No real personal data is ever placed in the lab, so none can be exfiltrated.

## 14.6 Stop conditions

An operator stops the run (kill switch) immediately when:

- anything answers that is not one of the lab services in 14.2;
- the gate refuses a step for a reason the operator does not understand;
- the VM shows unexpected traffic from other addresses;
- the supervisor asks to stop.

A stop is reported in the team channel and noted in the session log, with the audit-log entries of the run.

## 14.7 After the engagement

- The VM is stopped when idle (`PROJECT=qn-sentry-lab ./teardown.sh stop`) and deleted at the end of the course (`./teardown.sh delete`), together with the weak DNS records (checklist #61).
- The offensive reports are shared only with the supervisor.
- The audit log is kept with the project archive as proof that every action stayed in scope.
