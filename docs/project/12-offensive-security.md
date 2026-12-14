# 12. Offensive Security Module (design)

Design for the second phase of QN-Sentry, for the Cybersecurity course. Where the first
phase (Networks) was deliberately **passive** (only looking, never touching), this phase
adds an **active, offensive** layer: QN-Sentry does not only map a target's exposure, it
then **proves** the risk by exploiting it in a controlled lab, all the way to initial
access and post-exploitation, and reports every step with its remediation.

This is a design document. The work is broken into GitHub issues in section 12.11.

## 12.1 Goal

Turn the findings of a scan into a **demonstrated attack chain** against our own lab:

1. QN-Sentry scans the lab target (the passive modules we already have).
2. An **attack planner** reads the findings and builds an ordered plan of attacker
   techniques, mapped to MITRE ATT&CK.
3. An **executor** runs real offensive tools against the lab target, gains access, and
   escalates.
4. A **report** shows, per step: what was done, the ATT&CK technique, the evidence, and
   how to stop it.

The point we defend: **finding a weakness, proving it is exploitable, and showing how to
fix it**, the full red/blue loop, not just a scanner.

## 12.2 Scope: the one hard rule

Active exploitation runs **only against targets we own and are authorized to attack**: our
own test VM and the `badsecurityinc.be` lab environment. Never a real company, a real
client, or any third party.

This is not a promise in a document, it is **enforced in code**:

- A target can only be attacked when it is both **verified** (ownership check #48) **and**
  explicitly marked as a **lab target** (a new flag, set by hand, that production clients
  never get).
- The attack executor **refuses to run** against anything else and logs the refusal.
- The allowlist (#3) and per-IP approval (#81) still apply, now also to active steps.

This gate is our strongest design feature for the defense: "by construction, this tool
cannot be pointed at a real company."

## 12.3 The lab target

On the test VM (issue #2, now unblocked: we have cloud credits) we deploy, next to the
existing decoys, a small set of **intentionally vulnerable services** to attack. These are
our own planted, isolated weaknesses (in the spirit of Metasploitable / DVWA, but our own):

- A web app with a classic injectable parameter (SQL injection) behind the `dev.` subdomain.
- A weak admin login (reused / guessable credentials) for a brute-force / credential step.
- An outdated, exploitable service version (the decoy made genuinely exploitable in the lab).
  **As built (#105):** an admin-only "network diagnostics" tool bundled in the same web app,
  vulnerable to OS command injection, chained with a sudo misconfiguration inside its
  container and a root-only flag — rather than a separate container, since the executor
  attacks one `base_url` per run (12.6); the attack narrative ("a shell, then root, on the
  first host") is the same either way.
- A second internal host, reachable only from the first, as a **pivot** target.

All of it is firewalled to the lab, carries a visible "fictitious, student lab" notice, and
holds no real personal data (GDPR, consistent with 5.x).

## 12.4 Architecture

The offensive layer extends the existing platform; it does not replace it.

```
QN-Sentry scan (passive modules)  ->  findings (existing format)
                                        |
                                 Attack Planner (AI)        reads findings, outputs an
                                        |                     ordered plan of ATT&CK steps
                                 Authorization Gate          lab-target + verified or refuse
                                        |
                                 Tool Executor              runs real tools per step,
                                        |                     parses output back to findings
                                 Post-exploitation          privesc, loot, pivot
                                        |
                                 Offensive Report           steps + ATT&CK + evidence + fix
```

- Same **finding format** and **ScanContext** as the passive modules, so results flow into
  the same dashboard, report and (optionally) risk score.
- The worker runs an **offensive run** as a new job type, separate from a normal scan, and
  only after a human starts it (12.7).

## 12.5 The attack chain (MITRE ATT&CK)

Each executed step is tagged with its ATT&CK technique so the report maps to a recognised
framework:

| Stage | Example technique | Against the lab |
|---|---|---|
| Reconnaissance | T1595 Active Scanning | ports and services of the VM |
| Initial Access | T1190 Exploit Public-Facing Application | SQLi on the dev web app |
| Credential Access | T1110 Brute Force | the weak admin login |
| Execution | T1059 Command and Scripting Interpreter | shell on the first host |
| Privilege Escalation | T1068 Exploitation for Privilege Escalation | misconfig on the VM |
| Discovery / Lateral Movement | T1046, T1021 | pivot to the second host |
| Collection | T1005 Data from Local System | planted fake loot |

We also map each step to the **cyber kill chain** for the management-facing part of the
report.

### 12.5.1 As built (#104, #105)

The full chain the catalog (`chain.py`) runs today, in order:

1. SQL injection login bypass (T1190) / data extraction (T1190) / weak-password guess (T1110)
   — any one is enough as a foothold; `admin_opener` falls back to the injection bypass when
   no stolen password is in the loot yet.
2. Command injection on the diagnostics tool (T1059) — the "shell on the first host".
3. Privilege escalation via the planted sudo misconfiguration (T1068).
4. Root-only loot collection (T1005) — proves the escalation by reading `/root/flag.txt`.
5. Internal service discovery (T1046) and loot collection (T1090) through the portal's SSRF
   — the pivot to the second host. (Not built: a literal T1021 SSH pivot; the SSRF relay
   already reaches and reads the second host, which is the goal that stage serves.)

Steps 2–4 and 5 are independent (neither needs the other's loot), so the planner may run them
in either order once a foothold exists; `allowed_next_steps` (12.7.1) only gates "pivot-stage"
steps behind any successful foothold, not a specific prior step.

## 12.6 Tools orchestrated

The executor drives established tools (reused, not reinvented), each wrapped like the
existing module tools (subprocess, parse output, into the finding format):

- Recon / vuln checks: `nmap` scripts, `nuclei`
- Web exploitation: `sqlmap` (SQLi), a small custom login/brute step (`hydra`-style) against
  the decoy credentials
- Exploitation / access: a chosen framework (for example Metasploit via `msfrpc`) or
  targeted scripts for the specific planted vulns
- Post-exploitation: scripted privesc checks and a controlled pivot

Everything runs from the worker, inside the lab network.

## 12.7 The AI planner

The AI is the **brain that orchestrates real tools**, not a magic exploit generator:

- Input: the scan findings plus the result of each executed step.
- Output: the next best technique and which tool to run with which parameters, with a short
  justification and the ATT&CK id.
- **Human-in-the-loop:** every offensive step is shown and **must be approved by a person**
  before it runs. There is a global **kill switch**.
- **Model choice:** a capable model is what matters, not an "uncensored" one. Options: a
  local open model (via Ollama) for a fully self-hosted demo, or a hosted API for better
  reasoning. Recommendation: let the model **plan and choose tools**, and let the tools do
  the exploiting; that is both stronger and keeps the model from inventing fake exploits.
  The prompt pins the scope to the lab target and the approved plan.

Why not an uncensored model: for our own lab it adds nothing a normal model plus real tools
does not already do, the smaller "uncensored" variants reason worse, and for a security
course a clear, scoped design scores higher than removed guardrails.

### 12.7.1 As built (#103, #108)

- **Replanning after every step.** When a run starts, the planner chooses the first step;
  after each executed step the worker asks it again with the scan findings (newest finished
  scan) and every step result so far. The choice is appended to the run's `plan` and waits for
  a human approval, or the planner ends the run. The plan therefore grows one step at a time.
- **The model only picks a number.** Code first computes the candidate steps
  (`allowed_next_steps`): every catalog step at most once (so every run ends), and the pivot
  steps only after a foothold step succeeded. The model answers
  `{"choice": <candidate number or "stop">, "justification": "..."}`; any other answer
  (not JSON, out of range, no justification) is refused and the **rule planner** chooses
  instead (first candidate in kill-chain order). The model never sees or sets a URL, a
  parameter or a command: those are pinned in the catalog (`offensive/chain.py`).
- **Model: local only, via Ollama** (`OLLAMA_URL`, `OLLAMA_MODEL`, default `qwen2.5:7b`,
  `format: json`, temperature 0). Nothing about the lab leaves our host. Optional compose
  service with `--profile planner`. Without `OLLAMA_URL`, or when Ollama is unreachable or
  slower than `OLLAMA_TIMEOUT_SECONDS`, the rule planner chooses, so a run never depends on
  the model being up.
- **Prompt injection.** Findings and step results contain text from the lab (page titles,
  banners) that an attacker could control. Each is flattened to one short line and the prompt
  marks it as data. The real control is structural: even a model that follows an injected
  instruction can only choose another allowed candidate or stop.
- **Audit.** Every choice is written to the audit log as `step_planned` with the planner
  (`rules` or `ollama:<model>`), the step and the justification (migration 0009), and the
  justification is shown with the step the operator approves.

## 12.8 Authorization gate (detail)

- New `lab_target` flag on a domain (or a separate `Target` record), set only by hand.
- An **offensive run** requires: `lab_target == true`, `verified`, permission confirmed, and
  a fresh ownership-record check, exactly like a scan, plus a second explicit confirmation
  in the UI ("I am authorized to attack this target").
- The executor re-checks all of this **before every step**, not just at the start.
- Any attempt against a non-lab target is refused and written to the audit log.

## 12.9 Safety, ethics, legal, logging

- **Lab-only**, enforced as above. Rules of engagement written down in the report.
- **Audit log**: every offensive action, its target, operator, timestamp and result, append
  only. This is both a safety control and demo material.
  Implemented in #107: table `offensive_audit_log` (migration 0008) without foreign keys, so
  it outlives deleted domains and runs, and a database trigger refuses UPDATE, DELETE and
  TRUNCATE. Refusals are written too (a start against a non-lab target, an approval of the
  wrong step, a step the gate blocked). Read it with `GET /api/offensive/audit?domain_id=&run_id=`.
  There is no login yet, so every offensive action carries the operator's name in its body;
  real authentication replaces that later (known limitation).
- **Human-in-the-loop** (#107): a run is created with its plan and waits in
  `awaiting_approval`. `POST /api/offensive/runs/{id}/approve {operator, step}` approves exactly
  the step shown (any other index is a 409), the worker executes that one step and the run waits
  again. No worker is held while a human decides, and the worker refuses a step that is not the
  one in the approved plan.
- **No real personal data** anywhere in the lab.
- **Reversible**: snapshots of the VM so we can reset between runs.
- The legal/ethical chapter (5.x) is extended for the active phase: Belgian law on
  unauthorized access, why self-owned lab + written authorization makes it legal, and the
  difference with the passive phase.

## 12.10 Deliverables (Cybersecurity course)

- The vulnerable lab on the VM, reproducible from code.
- The offensive module (planner + gate + executor + post-exploitation).
- A **demonstrated attack chain** end to end, recorded.
- An **offensive report**: the chain, the ATT&CK mapping, the evidence, and per step the
  **remediation** (the blue-team half).
- An updated legal/ethical chapter and the rules of engagement.

## 12.11 Proposed issues

Milestone **Offensive Security**. Vertical slices, each independently demonstrable:

1. (must) Test VM online with the base lab (reopen #2): VM, `dev.` subdomain, decoys, DNS.
2. (must) Intentionally vulnerable lab services on the VM (SQLi web app, weak admin login,
   exploitable outdated service, a second pivot host).
3. (must) Authorization gate for active exploitation: `lab_target` flag, per-step re-check,
   refuse-and-log otherwise.
4. (must) Offensive run as a new worker job type, started only by a human, with a kill switch.
5. (must) Tool executor framework: wrap offensive tools, parse output into the finding format.
6. (must) Attack planner (AI): findings -> ordered ATT&CK plan, with justification.
7. (must) Initial access: SQLi and weak-login exploitation to get a shell on the lab target.
8. (should) Post-exploitation: privilege escalation, loot, pivot to the second host.
9. (must) MITRE ATT&CK mapping and offensive report with per-step remediation.
10. (must) Human-in-the-loop approval and full audit logging of every offensive action.
11. (should) AI planner model integration (local via Ollama vs hosted API) and scoped prompts.
12. (could) Defender view: what logs/alerts each attack step would generate (blue team).
13. (must) Deliverables: end-to-end demo, offensive report, remediation guide, updated 5.x.

## 12.12 Open questions

- Exact assignment wording from the teacher (confirm with Quinten): how "offensive" is
  expected, any required framework, individual vs team scope.
- One VM with multiple services, or two VMs for a real pivot.
- Local model vs hosted API for the planner.
- Do offensive findings feed the existing risk score, or a separate "exploitability" score.
