"""The offensive executor (#102): gate before every step, kill switch, errors, loot, tools."""

import sys

import pytest

from qnsentry.offensive.authorization import NOT_LAB_TARGET, OWNERSHIP_WITHDRAWN, Authorization
from qnsentry.offensive.executor import KILLED, Step, Target, execute, run_tool
from qnsentry.offensive.exploits.base import StepResult


def ok_step(name: str, detail: dict | None = None) -> Step:
    return Step(name, "T0000", lambda target: StepResult(name, "T0000", True, "ok", detail or {}))


def always_allowed() -> Authorization:
    return Authorization.allow()


def test_runs_every_step_in_order_when_authorized():
    outcome = execute([ok_step("a"), ok_step("b")], Target("http://lab"), authorize=always_allowed)
    assert [r.step for r in outcome.results] == ["a", "b"]
    assert outcome.completed


def test_gate_is_asked_before_every_step():
    calls = []

    def authorize():
        calls.append(1)
        return Authorization.allow()

    execute([ok_step("a"), ok_step("b"), ok_step("c")], Target("http://lab"), authorize=authorize)
    assert len(calls) == 3


def test_refused_before_the_first_step_sends_nothing():
    ran = []
    step = Step("a", "T0000", lambda target: ran.append(1) or StepResult("a", "T0000", True, "ok"))
    outcome = execute([step], Target("http://lab"), authorize=lambda: Authorization.refuse(NOT_LAB_TARGET))
    assert ran == []
    assert outcome.results == []
    assert outcome.stopped_reason == NOT_LAB_TARGET


def test_record_withdrawn_mid_run_stops_before_the_next_step():
    verdicts = iter([Authorization.allow(), Authorization.refuse(OWNERSHIP_WITHDRAWN)])
    outcome = execute([ok_step("a"), ok_step("b")], Target("http://lab"), authorize=lambda: next(verdicts))
    assert [r.step for r in outcome.results] == ["a"]
    assert outcome.stopped_reason == OWNERSHIP_WITHDRAWN


def test_kill_switch_stops_the_run_without_asking_the_gate():
    asked = []

    def authorize():
        asked.append(1)
        return Authorization.allow()

    outcome = execute([ok_step("a")], Target("http://lab"), authorize=authorize, killed=lambda: True)
    assert asked == []
    assert outcome.stopped_reason == KILLED


def test_successful_step_detail_becomes_loot_for_later_steps():
    seen = {}

    def pivot(target: Target) -> StepResult:
        seen.update(target.loot)
        return StepResult("pivot", "T1021", True, "ok")

    steps = [ok_step("guess", {"password": "admin123"}), Step("pivot", "T1021", pivot)]
    execute(steps, Target("http://lab"), authorize=always_allowed)
    assert seen == {"password": "admin123"}


def test_a_step_that_raises_becomes_a_failed_result():
    def broken(target: Target) -> StepResult:
        raise RuntimeError("sqlmap is not installed in the worker image")

    outcome = execute([Step("broken", "T1190", broken)], Target("http://lab"), authorize=always_allowed)
    assert outcome.results[0].success is False
    assert "sqlmap is not installed" in outcome.results[0].evidence


def test_a_failed_step_does_not_stop_the_next_technique():
    failed = Step("bypass", "T1190", lambda t: StepResult.failed("bypass", "T1190", "the injection did not bypass the login"))
    outcome = execute([failed, ok_step("guess")], Target("http://lab"), authorize=always_allowed)
    assert [r.step for r in outcome.results] == ["bypass", "guess"]
    assert outcome.completed


def test_an_unreachable_target_stops_the_run():
    down = Step("bypass", "T1190", lambda t: StepResult.failed("bypass", "T1190", "could not reach the target: refused"))
    outcome = execute([down, ok_step("guess")], Target("http://lab"), authorize=always_allowed)
    assert [r.step for r in outcome.results] == ["bypass"]
    assert "bypass" in outcome.stopped_reason


def test_run_tool_returns_stdout():
    assert run_tool([sys.executable, "-c", "print('hi')"], timeout=30).strip() == "hi"


def test_run_tool_raises_with_the_last_stderr_line():
    with pytest.raises(RuntimeError, match="boom"):
        run_tool([sys.executable, "-c", "import sys; sys.exit('boom')"], timeout=30)


def test_run_tool_missing_binary():
    with pytest.raises(RuntimeError, match="not installed"):
        run_tool(["qnsentry-no-such-tool"], timeout=5)


def test_run_tool_timeout():
    with pytest.raises(RuntimeError, match="did not finish"):
        run_tool([sys.executable, "-c", "import time; time.sleep(5)"], timeout=0.5)


def test_results_carry_the_planned_step_name():
    # Regression: an exploit's own name ("data exfiltration") differed from the plan's ("data
    # extraction"), so the planner never saw the step as tried and offered it again forever.
    step = Step("SQL injection data extraction", "T1190", lambda target: StepResult(
        step="SQL injection data exfiltration", technique="T1190", success=True, evidence="ok"))

    outcome = execute([step], Target("http://lab"), authorize=always_allowed)

    assert outcome.results[0].step == "SQL injection data extraction"


def test_after_a_full_catalog_run_the_planner_offers_nothing():
    # Every catalog step, run through the executor with its real exploit name, counts as tried
    from qnsentry.offensive.chain import catalog
    from qnsentry.offensive.planner import StepFact, allowed_next_steps

    entries = catalog()
    fake = [Step(e.step.name, e.step.technique, lambda target, t=e.step.technique: StepResult(
        step="an exploit's own name", technique=t, success=True, evidence="ok")) for e in entries]
    outcome = execute(fake, Target("http://lab"), authorize=always_allowed)
    history = [StepFact(r.step, r.technique, r.success, r.evidence) for r in outcome.results]

    assert allowed_next_steps(entries, history) == []
