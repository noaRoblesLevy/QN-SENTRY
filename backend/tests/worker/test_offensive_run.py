"""The offensive run job (#101): the gate and the kill switch before every step, each result
stored as it happens, and the run's end state."""

import os
from datetime import UTC, datetime

for name, value in {"POSTGRES_USER": "test", "POSTGRES_PASSWORD": "test", "POSTGRES_DB": "test"}.items():
    os.environ.setdefault(name, value)

from qnsentry import verification  # noqa: E402
from qnsentry.db import models  # noqa: E402
from qnsentry.db.models import OffensiveRunStatus  # noqa: E402
from qnsentry.offensive.authorization import NOT_LAB_TARGET, OWNERSHIP_WITHDRAWN  # noqa: E402
from qnsentry.offensive.executor import KILLED, Step  # noqa: E402
from qnsentry.offensive.exploits.base import StepResult  # noqa: E402
from qnsentry.worker import offensive  # noqa: E402

NOW = datetime(2026, 12, 14, tzinfo=UTC)


class FakeSession:
    """Enough of a session for run_chain. `before_refresh` simulates another session (the API)
    changing a row between two steps."""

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


def lab_run(**domain):
    fields = {"name": "lab.badsecurityinc.be", "lab_target": True, "permission_confirmed_at": NOW, "verified_at": NOW}
    fields.update(domain)
    return models.OffensiveRun(
        id=7,
        domain=models.Domain(**fields),
        target_url="http://dev.lab.badsecurityinc.be",
        confirmed_at=NOW,
        status=OffensiveRunStatus.RUNNING,
    )


def step(name, success=True, detail=None, evidence="ok", calls=None):
    def run(target):
        if calls is not None:
            calls.append((name, dict(target.loot)))
        return StepResult(name, "T1190", success, evidence, detail or {})

    return Step(name, "T1190", run)


def stored(db):
    return [item for item in db.added if isinstance(item, models.OffensiveStep)]


def test_every_step_runs_and_is_stored_and_the_run_completes():
    db, run, calls = FakeSession(), lab_run(), []

    offensive.run_chain(db, run, [step("a", detail={"password": "admin123"}, calls=calls), step("b", calls=calls)], lookup=lambda d: True)

    assert [s.step for s in stored(db)] == ["a", "b"]
    assert stored(db)[0].detail == {"password": "admin123"}
    # the loot of step a reached step b
    assert calls[1] == ("b", {"password": "admin123"})
    assert run.status == OffensiveRunStatus.COMPLETED
    assert run.stopped_reason is None and run.finished_at is not None


def test_each_result_is_committed_when_its_step_ends():
    db, run = FakeSession(), lab_run()
    commits_seen = []

    def watch(target):
        commits_seen.append(db.commits)
        return StepResult("b", "T1190", True, "ok")

    offensive.run_chain(db, run, [step("a"), Step("b", "T1190", watch)], lookup=lambda d: True)

    # step a was already committed before step b started
    assert commits_seen == [1]


def test_the_kill_switch_stops_the_run_before_the_next_step():
    run = lab_run()

    def kill_after_first_step(refreshes):
        # refreshes: 1 = kill check step a, 2 = gate step a, 3 = kill check step b
        if refreshes == 3:
            run.kill_requested_at = NOW

    db = FakeSession(kill_after_first_step)
    offensive.run_chain(db, run, [step("a"), step("b")], lookup=lambda d: True)

    assert [s.step for s in stored(db)] == ["a"]
    assert run.status == OffensiveRunStatus.STOPPED
    assert run.stopped_reason == KILLED


def test_a_lab_target_cleared_mid_run_stops_it():
    run = lab_run()

    def unmark_after_first_step(refreshes):
        if refreshes == 4:  # the gate check of step b
            run.domain.lab_target = False

    db = FakeSession(unmark_after_first_step)
    offensive.run_chain(db, run, [step("a"), step("b")], lookup=lambda d: True)

    assert [s.step for s in stored(db)] == ["a"]
    assert run.stopped_reason == NOT_LAB_TARGET


def test_a_pulled_ownership_record_stops_the_run_and_withdraws_verification():
    db, run = FakeSession(), lab_run()
    answers = iter([True, False])

    offensive.run_chain(db, run, [step("a"), step("b")], lookup=lambda d: next(answers))

    assert [s.step for s in stored(db)] == ["a"]
    assert run.status == OffensiveRunStatus.STOPPED
    assert run.stopped_reason == OWNERSHIP_WITHDRAWN
    assert run.domain.verified_at is None


def test_a_failed_dns_lookup_stops_the_run_instead_of_continuing():
    db, run = FakeSession(), lab_run()

    def broken(domain):
        raise verification.VerificationLookupFailed("timeout")

    offensive.run_chain(db, run, [step("a")], lookup=broken)

    assert stored(db) == []
    assert run.stopped_reason == offensive.LOOKUP_FAILED
    # a DNS problem is not a withdrawn record: the verification stays
    assert run.domain.verified_at == NOW


def test_an_unreachable_target_stops_the_run_with_the_failed_step_stored():
    db, run = FakeSession(), lab_run()

    offensive.run_chain(
        db, run, [step("a", success=False, evidence="could not reach the target: refused"), step("b")], lookup=lambda d: True
    )

    assert [s.step for s in stored(db)] == ["a"]
    assert run.status == OffensiveRunStatus.STOPPED
    assert "unreachable" in run.stopped_reason


def test_a_failed_step_does_not_stop_the_run():
    db, run = FakeSession(), lab_run()

    offensive.run_chain(db, run, [step("a", success=False, evidence="not vulnerable"), step("b")], lookup=lambda d: True)

    assert [(s.step, s.success) for s in stored(db)] == [("a", False), ("b", True)]
    assert run.status == OffensiveRunStatus.COMPLETED


def test_the_default_chain_is_initial_access_then_pivot():
    from qnsentry.offensive.chain import default_chain

    assert [s.technique for s in default_chain()] == ["T1190", "T1190", "T1110", "T1046", "T1090"]
