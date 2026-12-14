# 13. Offensive Security Module (status and roadmap)

A living status page for the offensive phase. The design is in
[`12-offensive-security.md`](12-offensive-security.md); the work is tracked as issues on the
**Offensive Security** milestone. This page shows, in one place, what is already built and
what is left, so anyone can pick up the next piece.

The hard scope rule from 12.2 still holds everywhere: active exploitation runs **only against a
lab we own and are authorized to attack**, enforced in code by the authorization gate.

## 13.1 The pipeline, end to end

Scan findings feed an **attack planner**, which chooses the next ATT&CK step from a fixed
catalog; a human approves each step; an **executor** runs it against the lab behind the
**authorization gate**; every step is stored, mapped to MITRE ATT&CK, and turned into a
report. All of this is in place today.

How it all works, including the AI planner, is explained for a reader new to the project in
[chapter 8 of the final report](../report/report.md#8-offensive-phase-how-the-active-module-works),
with an architecture drawing, a sequence drawing of one run, the run states and the planner's
decision flow.

## 13.2 Done

Each slice is merged on `main` with its tests green.

| Area | Issue | PR | What it adds |
| --- | --- | --- | --- |
| Authorization gate | #100 | #111 | `lab_target` flag, pure gate re-checked before every step, refuse-and-log |
| Test VM + base lab | #98 | #112 | Provisioning of the lab VM with the decoy test environment (startup-script) |
| Vulnerable lab services | #99 | #113 | SQLi dev portal (auth bypass + UNION leak), internal pivot host |
| Initial access | #104 | #114 | SQLi login bypass, UNION data extraction, admin password guessing |
| Executor framework | #102 | #115 | Step runner: gate + kill-switch check per step, results into loot |
| Post-exploitation: pivot | #105 | #116 | SSRF pivot through the portal: internal discovery and loot |
| Offensive run (worker job) | #101 | #117 | Human-started run, scope check, global kill switch, migration 0007 |
| Human-in-the-loop + audit | #107 | #118 | Per-step approval, append-only audit log, migration 0008 |
| ATT&CK report | #106 | #119 | PDF engagement report: kill chain, per-step ATT&CK + remediation |
| AI planner | #103, #108 | #120 | Planner picks each next step, local via Ollama, rule fallback, migration 0009 |
| Operator dashboard | (ui) | #121 | Mark lab targets, start a run, approve steps, kill switch, attack chain + ATT&CK |
| Post-exploitation: privesc + RCE | #99, #105 | #123 | Admin diagnostics with OS command injection (T1059), sudo misconfiguration to root (T1068), root-only loot (T1005) |
| Defender view | #109 | #124 | Per step: log source, captured log line, detection rule, visibility with default logging; in the PDF and the dashboard |
| Fix: step names | (bug) | #125 | Results stored under the planned step name; a live run looped on 4 of the 8 steps before |

The AI planner (#120) has been verified against a real local Ollama model (`qwen2.5:7b`): it
returns a valid choice from the allowed candidates with a finding-based justification, and
falls back to the rule planner on any unusable answer.

## 13.3 Left to do

The code of the offensive module is complete. What is left is the deliverable work of #110:

1. **Record the demo** following chapter 16 (local stack + `testenv/vm/docker-compose.demo.yml`).
   The script was rehearsed on 14/12/2026 as run 2: all 8 steps succeeded once each, three flags
   were recovered, and the run left 27 audit-log entries. The portal's access log of that run is
   kept as evidence in [`evidence/offensive-run-2-access.txt`](evidence/offensive-run-2-access.txt).
2. **Hand in** the offensive report of the recorded run, the remediation guide (chapter 15), the
   rules of engagement (chapter 14) and the legal section 5.7.
3. **Optional re-test** after applying the fixes of chapter 15 to a copy of the lab: the before
   and after reports together prove the remediation (15.8).

## 13.4 External / parallel

- **DNS**: an `A` record for `dev.badsecurityinc.be` pointing at the lab VM is still needed
  (finishes #98); afterwards un-pend the `dev.` entries in the detection-rate ground truth.
- The lab VM is kept **stopped** when idle to save credits; start it before a live test and
  stop it afterwards.
