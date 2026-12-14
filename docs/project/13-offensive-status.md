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

The AI planner (#120) has been verified against a real local Ollama model (`qwen2.5:7b`): it
returns a valid choice from the allowed candidates with a finding-based justification, and
falls back to the rule planner on any unusable answer.

## 13.3 Left to do

In dependency order. Each is a vertical slice: branch, build, test, PR.

1. **Exploitable outdated service (RCE)** — remainder of #99. The fourth planted weakness that
   was deliberately deferred: a genuinely exploitable outdated service that yields an **OS shell**
   (T1059) and **privilege escalation** (T1068). Must sit behind the firewall (our source IP
   only), never public. This unblocks the shell/privesc half of #105.
2. **Post-exploitation: privesc and shell** — remaining half of #105 (T1021/T1068), on top of the
   RCE service above.
3. **Defender view** — #109 (could). Per attack step, which logs and alerts it would generate;
   closes the red/blue loop.
4. **Deliverables** — #110. End-to-end demo recording (scan -> plan -> exploit -> pivot ->
   report), the offensive report, the remediation guide, and the legal/ethical chapter (5.x)
   extended for the active phase plus written rules of engagement.

## 13.4 External / parallel

- **DNS**: an `A` record for `dev.badsecurityinc.be` pointing at the lab VM is still needed
  (finishes #98); afterwards un-pend the `dev.` entries in the detection-rate ground truth.
- The lab VM is kept **stopped** when idle to save credits; start it before a live test and
  stop it afterwards.
