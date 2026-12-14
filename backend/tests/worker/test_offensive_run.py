"""The offensive run job (#101, #107): one approved step per job, the gate and the kill switch
before it, its result stored and audited, then the run pauses for the next approval or ends."""

import os
from datetime import UTC, datetime

for name, value in {"POSTGRES_USER": "test", "POSTGRES_PASSWORD": "test", "POSTGRES_DB": "test"}.items():
    os.environ.setdefault(name, value)

from qnsentry import verification  # noqa: E402
from qnsentry.db import models  # noqa: E402
from qnsentry.db.models import AuditAction, OffensiveRunStatus  # noqa: E402
from qnsentry.offensive.authorization import NOT_LAB_TARGET, OWNERSHIP_WITHDRAWN  # noqa: E402
from qnsentry.offensive.executor import KILLED, Step  # noqa: E402
from qnsentry.offensive.exploits.base import StepResult  # noqa: E402
from qnsentry.offensive.planner import PlanDecision  # noqa: E402
from qnsentry.worker import offensive  # noqa: E402

NOW = datetime(2026, 12, 14, tzinfo=UTC)


class FakeSession:
    """Enough of a session for run_approved_step. `before_refresh` simulates another session
    (the API) changing a row between two checks."""

    def __init__(self, before_refresh=None):
        self.added, self.commits, self.refreshes = [], 0, 0
        self.before_refresh = before_refresh or (lambda count: None)

    def add(self, item):
        self.added.append(item)

    def commit(self):
        self.commits += 1

    def refresh(self, item):
        self.refreshes += 1
        self.before_refresh(self.refreshes)


def step(name, success=True, detail=None, evidence="ok", calls=None):
    def run(target):
        if calls is not None:
            calls.append((name, dict(target.loot)))
        return StepResult(name, "T1190", success, evidence, detail or {})

    return Step(name, "T1190", run)


def lab_run(steps, next_step=0, **domain):
    fields = {"name": "lab.badsecurityinc.be", "lab_target": True, "permission_confirmed_at": NOW, "verified_at": NOW}
    fields.update(domain)
    return models.OffensiveRun(
        id=7,
        domain=models.Domain(id=3, **fields),
        target_url="http://dev.lab.badsecurityinc.be",
        confirmed_at=NOW,
        started_by="noa",
        approved_by="quinten",
        # the plan grows one step at a time: up to the step that runs now
        plan=[{"name": s.name, "technique": s.technique} for s in steps[: next_step + 1]],
        next_step=next_step,
        status=OffensiveRunStatus.RUNNING,
    )


def stored(db):
    return [item for item in db.added if isinstance(item, models.OffensiveStep)]


def audited(db):
    return [(e.action, e.result) for e in db.added if isinstance(e, models.OffensiveAuditEntry)]


def present(domain):
    return True


def end(run):
    return PlanDecision(None, "nothing left", "rules")


def then(next_step):
    def plan(run):
        return PlanDecision(next_step, "because", "rules")

    return plan


def test_only_the_approved_step_runs_and_the_run_waits_for_the_next():
    calls = []
    steps = [step("a", calls=calls), step("b", calls=calls)]
    db, run = FakeSession(), lab_run(steps)

    offensive.run_approved_step(db, run, steps, lookup=present, plan=then(steps[1]))

    assert [s.step for s in stored(db)] == ["a"]
    assert [name for name, _ in calls] == ["a"]
    assert run.status == OffensiveRunStatus.AWAITING_APPROVAL
    assert run.next_step == 1
    assert run.pending_step == {
        "index": 1, "name": "b", "technique": "T1190", "justification": "because", "planner": "rules"
    }
    # the next step needs a new approval, by whoever gives it
    assert run.approved_by is None


def test_the_planner_sees_the_step_that_just_ran():
    seen = []
    steps = [step("a", success=False, evidence="not vulnerable"), step("b")]
    db, run = FakeSession(), lab_run(steps)

    def plan(run):
        seen.extend(offensive.history_of(run))
        return end(run)

    offensive.run_approved_step(db, run, steps, lookup=present, plan=plan)

    assert [(fact.step, fact.success, fact.evidence) for fact in seen] == [("a", False, "not vulnerable")]


def test_the_planners_choice_is_audited():
    steps = [step("a"), step("b")]
    db, run = FakeSession(), lab_run(steps)

    offensive.run_approved_step(db, run, steps, lookup=present, plan=then(steps[1]))

    [entry] = [e for e in db.added if getattr(e, "action", None) == AuditAction.STEP_PLANNED]
    assert (entry.result, entry.technique, entry.operator) == ("planned", "T1190", "worker")
    assert entry.detail == "rules: b. because"


def test_a_planner_that_ends_the_run_completes_it_and_says_why():
    steps = [step("a"), step("b")]
    db, run = FakeSession(), lab_run(steps)

    offensive.run_approved_step(db, run, steps, lookup=present, plan=end)

    assert run.status == OffensiveRunStatus.COMPLETED
    assert len(run.plan) == 1
    assert (AuditAction.STEP_PLANNED, "end") in audited(db)


def test_the_planner_is_not_asked_when_the_run_stopped():
    asked = []
    steps = [step("a"), step("b")]
    run = lab_run(steps)
    run.kill_requested_at = NOW

    offensive.run_approved_step(FakeSession(), run, steps, lookup=present, plan=lambda r: asked.append(r))

    assert asked == []


def test_the_executed_step_is_audited_with_its_approver():
    steps = [step("a"), step("b")]
    db, run = FakeSession(), lab_run(steps)

    offensive.run_approved_step(db, run, steps, lookup=present, plan=end)

    [entry] = [e for e in db.added if getattr(e, "action", None) == AuditAction.STEP_EXECUTED]
    assert (entry.action, entry.result, entry.technique) == (AuditAction.STEP_EXECUTED, "succeeded", "T1190")
    assert entry.operator == "worker"
    assert "approved by quinten" in entry.detail
    assert (entry.run_id, entry.domain_id, entry.target) == (7, 3, "http://dev.lab.badsecurityinc.be")


def test_the_last_step_completes_the_run():
    steps = [step("a"), step("b")]
    db, run = FakeSession(), lab_run(steps, next_step=1)

    offensive.run_approved_step(db, run, steps, lookup=present, plan=end)

    assert run.status == OffensiveRunStatus.COMPLETED
    assert run.stopped_reason is None and run.finished_at is not None
    assert audited(db)[-1] == (AuditAction.RUN_FINISHED, "completed")


def test_the_loot_of_earlier_steps_reaches_a_later_job():
    calls = []
    steps = [step("a"), step("b", calls=calls)]
    run = lab_run(steps, next_step=1)
    run.steps = [
        models.OffensiveStep(step="a", technique="T1190", success=True, evidence="ok", detail={"password": "admin123"}),
        models.OffensiveStep(step="x", technique="T1190", success=False, evidence="no", detail={"password": "wrong"}),
    ]

    offensive.run_approved_step(FakeSession(), run, steps, lookup=present, plan=end)

    # only what successful steps learned
    assert calls == [("b", {"password": "admin123"})]


def test_a_step_that_is_not_the_approved_one_never_runs():
    calls = []
    approved = [step("a"), step("b")]
    db, run = FakeSession(), lab_run(approved)
    # the code's chain changed after the human approved the plan
    changed = [step("something else", calls=calls), step("b")]

    offensive.run_approved_step(db, run, changed, lookup=present, plan=end)

    assert calls == [] and stored(db) == []
    assert run.status == OffensiveRunStatus.FAILED
    assert run.stopped_reason == offensive.PLAN_CHANGED


def test_the_kill_switch_stops_the_run_before_the_step():
    steps = [step("a"), step("b")]
    run = lab_run(steps)
    run.kill_requested_at = NOW
    db = FakeSession()

    offensive.run_approved_step(db, run, steps, lookup=present, plan=end)

    assert stored(db) == []
    assert run.status == OffensiveRunStatus.STOPPED
    assert run.stopped_reason == KILLED
    assert (AuditAction.STEP_BLOCKED, "refused") in audited(db)


def test_a_kill_during_the_step_ends_the_run_after_it():
    steps = [step("a"), step("b")]
    run = lab_run(steps)

    def kill_while_running(refreshes):
        # refreshes: 1 = kill check, 2 = gate, 3 = the check after the step
        if refreshes == 3:
            run.kill_requested_at = NOW

    db = FakeSession(kill_while_running)
    offensive.run_approved_step(db, run, steps, lookup=present, plan=end)

    assert [s.step for s in stored(db)] == ["a"]
    assert run.status == OffensiveRunStatus.STOPPED
    assert run.stopped_reason == KILLED


def test_a_cleared_lab_target_blocks_the_step():
    steps = [step("a")]
    db, run = FakeSession(), lab_run(steps, lab_target=False)

    offensive.run_approved_step(db, run, steps, lookup=present, plan=end)

    assert stored(db) == []
    assert run.stopped_reason == NOT_LAB_TARGET
    assert (AuditAction.STEP_BLOCKED, "refused") in audited(db)


def test_a_pulled_ownership_record_stops_the_run_and_withdraws_verification():
    steps = [step("a")]
    db, run = FakeSession(), lab_run(steps)

    offensive.run_approved_step(db, run, steps, lookup=lambda d: False, plan=end)

    assert stored(db) == []
    assert run.stopped_reason == OWNERSHIP_WITHDRAWN
    assert run.domain.verified_at is None


def test_a_failed_dns_lookup_stops_the_run_instead_of_continuing():
    steps = [step("a")]
    db, run = FakeSession(), lab_run(steps)

    def broken(domain):
        raise verification.VerificationLookupFailed("timeout")

    offensive.run_approved_step(db, run, steps, lookup=broken, plan=end)

    assert stored(db) == []
    assert run.stopped_reason == offensive.LOOKUP_FAILED
    # a DNS problem is not a withdrawn record: the verification stays
    assert run.domain.verified_at == NOW


def test_an_unreachable_target_stops_the_run_with_the_failed_step_stored():
    steps = [step("a", success=False, evidence="could not reach the target: refused"), step("b")]
    db, run = FakeSession(), lab_run(steps)

    offensive.run_approved_step(db, run, steps, lookup=present, plan=end)

    assert [s.step for s in stored(db)] == ["a"]
    assert run.status == OffensiveRunStatus.STOPPED
    assert "unreachable" in run.stopped_reason
    assert (AuditAction.STEP_EXECUTED, "failed") in audited(db)


def test_a_failed_step_still_lets_the_run_continue_to_the_next_approval():
    steps = [step("a", success=False, evidence="not vulnerable"), step("b")]
    db, run = FakeSession(), lab_run(steps)

    offensive.run_approved_step(db, run, steps, lookup=present, plan=then(steps[1]))

    assert run.status == OffensiveRunStatus.AWAITING_APPROVAL
    assert run.next_step == 1


def test_the_default_chain_is_initial_access_then_privesc_then_pivot():
    from qnsentry.offensive.chain import default_chain

    assert [s.technique for s in default_chain()] == [
        "T1190", "T1190", "T1110", "T1059", "T1068", "T1005", "T1046", "T1090",
    ]


def test_a_plan_from_before_the_planner_still_runs_its_steps():
    # runs started before #103 stored the whole chain up front
    steps = [step("a"), step("b")]
    db, run = FakeSession(), lab_run(steps)
    run.plan = [{"name": s.name, "technique": s.technique} for s in steps]

    asked = []
    offensive.run_approved_step(db, run, steps, lookup=present, plan=lambda r: asked.append(r))

    assert [s.step for s in stored(db)] == ["a"]
    # the stored next step is kept, not replanned
    assert asked == []
    assert run.pending_step == {"index": 1, "name": "b", "technique": "T1190"}


def test_the_planner_reads_the_findings_of_the_newest_finished_scan():
    domain = models.Domain(name="lab.badsecurityinc.be")
    running = models.Scan(id=2, risk_score=None)
    running.findings = [models.Finding(module="x", type="t", title="unfinished", description="", severity="high", asset="a")]
    done = models.Scan(id=1, risk_score=40)
    done.findings = [models.Finding(module="phishing", type="t", title="SPF missing", description="", severity="medium", asset="lab")]
    domain.scans = [running, done]

    facts = offensive.findings_of(domain)

    assert [(f.title, f.severity, f.module, f.asset) for f in facts] == [("SPF missing", "medium", "phishing", "lab")]
