# 16. Offensive Demo (Cybersecurity course)

Part of #110. The recorded end-to-end demo of the offensive phase: **scan -> plan -> exploit ->
escalate -> pivot -> report**, against our own lab only (rules of engagement, chapter 14). The
passive demo of the Networks course is chapter 11.

## 16.1 Storyline

The scan of chapter 11 says what an attacker *could* do with BadSecurityInc's public footprint.
This demo proves it: the same platform takes the company's own lab, plans an attack step by
step, has a human approve each step, breaks in through the dev portal, becomes root, pivots to a
host that is not even reachable from outside, and ends with a report that pairs every step with
how to stop it and what a defender would have seen.

One rule for the whole demo, said out loud at the start: **this is our own lab**. The target is
marked as lab target, its ownership is verified by DNS, and the gate checks that again before
every single step.

## 16.2 Setup (local, recorded)

The demo runs locally so it does not depend on the VM or on DNS for `dev.badsecurityinc.be`.

1. Start the QN-Sentry stack from the repository root: `docker compose up -d --build`
   (with the local port override if 8000/8080 are taken). Optional AI planner:
   `docker compose --profile planner up -d` and set `OLLAMA_URL=http://ollama:11434` in `.env`;
   without it the rule planner is used and the demo is identical apart from the justifications.
2. Start the lab next to it, attached to the stack's network:
   `cd testenv/vm && docker compose -f docker-compose.vuln.yml -f docker-compose.demo.yml up -d --build`.
3. In the dashboard, BadSecurityInc's domain `badsecurityinc.be` must be verified (permission
   confirmed and the TXT record present, 5.1).
4. Enter the operator name in the dashboard (top of the offensive panel).

## 16.3 Script

| Time | Screen | Action | What to say |
|---|---|---|---|
| 0:00 | Client page, offensive panel | Mark `badsecurityinc.be` as lab target with lab URL `http://dev.badsecurityinc.be:8000` | "Only a domain we own can be marked. A URL outside this domain is refused and the refusal is in the audit log." |
| 0:30 | Offensive panel | Tick "I am authorized to attack this target", start a run | "A human starts every run. The planner proposes the first step and the run waits." |
| 0:45 | Run page | Show the planned step, its ATT&CK technique and the planner's justification; approve | "Nothing is sent before approval. The gate checks lab target, permission, verification and the DNS record again, now." |
| 1:15 | Run page | SQL injection login bypass succeeds; approve the data extraction | "Initial access: the login is bypassed without a password; the UNION leaks the secrets table (T1190)." |
| 2:00 | Run page | Password guessing, then command injection | "admin123 is the 4th guess (T1110). The admin diagnostics tool pastes input into a shell: we have code execution (T1059)." |
| 2:45 | Run page | Sudo escalation and root loot | "The service user may run python3 as root without a password: root in one call (T1068), and the root-only flag (T1005)." |
| 3:30 | Run page | Internal discovery and loot through the portal | "The internal host is not reachable from outside. The portal's health check is our proxy: we find it and take its flag (T1046, T1090)." |
| 4:15 | Run page | Kill-chain strip and the defender-view panels | "How far we got on the kill chain, and per step what a defender would have seen: the login bypass hides in a POST body, the sudo line is lost because the container has no syslog." |
| 4:45 | Run page | Audit log of the run | "Every action, approval and refusal, append-only: the database refuses to change it." |
| 5:15 | PDF | Download the offensive report | "The deliverable: per step the evidence, the ATT&CK mapping, the defender view and the remediation." |
| 5:45 | Remediation guide | Chapter 15 | Hand over: the fixes, and the re-test that proves them. |

Also show once, briefly: the **kill switch** (start a second run, press the global kill switch,
the run stops before its next step) and a **refusal** (try to mark the lab with
`http://example.com` as lab URL: refused and audited).

## 16.4 Recording

Record the screen at 1080p with the dashboard in the browser and the PDF viewer, without
notifications. Keep the raw recording and cut only waiting time. Save it with the deliverables
(9.1) and keep the run's PDF and audit-log export next to it as proof that the recording shows a
real run.

## 16.5 Fallbacks

| Problem | Fallback |
|---|---|
| The worker cannot resolve `dev.badsecurityinc.be` | The lab was started without `docker-compose.demo.yml`, or before the stack (the network `qn-sentry_default` must exist first) |
| The gate refuses with a DNS error | No internet on the demo machine: the TXT record must be readable. Use a recording of a previous run |
| Ollama is slow or not running | Leave `OLLAMA_URL` empty: the rule planner takes over with the same steps |
| A step fails unexpectedly | Reset the lab: `docker compose -f docker-compose.vuln.yml -f docker-compose.demo.yml up -d --force-recreate` and start a new run |

## 16.6 Rehearsal (14/12/2026)

Run through the real stack with the setup of 16.2 (rule planner):

- Marking the lab with lab URL `http://example.com` was refused: "http://example.com is not part
  of the lab badsecurityinc.be, so it may not be attacked."
- Run 1 exposed a bug: the planner kept offering the data-extraction step (fixed in #125). It was
  stopped with the stop button, which proves the stop path.
- Run 2: all 8 steps succeeded once each, in the order of 16.3, and recovered the three flags
  (`sql_injection_on_the_dev_portal`, `escalated_to_root_via_sudo_misconfig`,
  `pivoted_to_the_internal_host`). 27 audit-log entries; the report PDF was generated.
- From the worker, `internal-host` does not resolve: the overlay only exposes the portal, so the
  pivot really has to go through the portal.
- The portal's access log of run 2 is in [`evidence/offensive-run-2-access.txt`](evidence/offensive-run-2-access.txt);
  the defender view (#124) uses these lines.

## 16.7 Afterwards

Stop the lab (`docker compose -f docker-compose.vuln.yml -f docker-compose.demo.yml down`), and
stop the VM if it was used (chapter 14.7).
